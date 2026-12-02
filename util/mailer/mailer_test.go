package mailer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUsername = "relay-user"
	testPassword = "relay-secret"
)

// fakeSMTPCapabilities describes which ESMTP features a fake server offers.
type fakeSMTPCapabilities struct {
	// startTLS advertises STARTTLS and performs the upgrade on the command.
	startTLS bool
	// auth advertises AUTH PLAIN/LOGIN and enforces a successful login.
	auth bool
	// implicitTLS wraps the listener in TLS from the first byte.
	implicitTLS bool
}

// fakeSMTPSession records what happened during one accepted connection.
type fakeSMTPSession struct {
	tlsUpgraded  bool
	authObserved bool
	authUser     string
	from         string
	to           string
	data         string
	closed       bool
}

// fakeSMTP is a single-connection SMTP server whose capabilities are chosen
// per test. It serves the three acceptance profiles: STARTTLS without AUTH,
// TLS with AUTH, and a plain server without TLS.
type fakeSMTP struct {
	listener net.Listener
	caps     fakeSMTPCapabilities
	tlsCert  tls.Certificate

	mu      sync.Mutex
	session fakeSMTPSession
}

func newFakeSMTP(t *testing.T, caps fakeSMTPCapabilities) *fakeSMTP {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	f := &fakeSMTP{listener: ln, caps: caps}

	if caps.startTLS || caps.implicitTLS {
		f.tlsCert = newTestCertificate(t)
	}
	if caps.implicitTLS {
		f.listener = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{f.tlsCert}})
		// An implicit-TLS connection is secure from the first byte, so EHLO
		// may advertise AUTH without waiting for a STARTTLS upgrade.
		f.session.tlsUpgraded = true
	}

	t.Cleanup(func() { _ = ln.Close() })

	go f.accept()
	return f
}

func (f *fakeSMTP) accept() {
	conn, err := f.listener.Accept()
	if err != nil {
		return
	}
	defer func() {
		f.mu.Lock()
		f.session.closed = true
		f.mu.Unlock()
		_ = conn.Close()
	}()
	f.serve(conn)
}

func (f *fakeSMTP) serve(conn net.Conn) {
	rd := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }

	write("220 fake ESMTP ready")

	// When the server requires auth, MAIL/RCPT are refused until login.
	authenticated := !f.caps.auth

	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(cmd)

		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			f.writeEhlo(conn)
		case upper == "STARTTLS":
			if !f.caps.startTLS {
				write("502 command not implemented")
				continue
			}
			write("220 go ahead")
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.tlsCert}})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			rd = bufio.NewReader(conn)
			f.mu.Lock()
			f.session.tlsUpgraded = true
			f.mu.Unlock()
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			if !f.caps.auth {
				write("502 command not implemented")
				continue
			}
			if !f.checkPlainAuth(cmd) {
				write("535 authentication credentials invalid")
				continue
			}
			authenticated = true
			write("235 authentication successful")
		case upper == "AUTH LOGIN":
			if !f.caps.auth {
				write("502 command not implemented")
				continue
			}
			write("334 VXNlcm5hbWU6") // "Username:"
			userLine, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			write("334 UGFzc3dvcmQ6") // "Password:"
			passLine, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if decodeB64(strings.TrimSpace(userLine)) != testUsername ||
				decodeB64(strings.TrimSpace(passLine)) != testPassword {
				write("535 authentication credentials invalid")
				continue
			}
			authenticated = true
			f.mu.Lock()
			f.session.authObserved = true
			f.session.authUser = decodeB64(strings.TrimSpace(userLine))
			f.mu.Unlock()
			write("235 authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if !authenticated {
				write("530 authentication required")
				continue
			}
			f.mu.Lock()
			f.session.from = cmd[len("MAIL FROM:"):]
			f.mu.Unlock()
			write("250 ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			if !authenticated {
				write("530 authentication required")
				continue
			}
			f.mu.Lock()
			f.session.to = cmd
			f.mu.Unlock()
			write("250 ok")
		case upper == "DATA":
			write("354 send content")
			var b strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.session.data = b.String()
			f.mu.Unlock()
			write("250 queued")
		case upper == "QUIT":
			write("221 bye")
			return
		case upper == "NOOP" || upper == "RSET":
			write("250 ok")
		default:
			write("500 unrecognised command")
		}
	}
}

// writeEhlo sends a standards-shaped multi-line 250 reply, advertising
// STARTTLS/AUTH only when the capability is enabled and (for AUTH) only on an
// already secure connection.
func (f *fakeSMTP) writeEhlo(conn net.Conn) {
	var lines []string
	secureNow := f.caps.implicitTLS || f.session.tlsUpgraded
	if f.caps.startTLS && !f.session.tlsUpgraded {
		lines = append(lines, "STARTTLS")
	}
	if f.caps.auth && secureNow {
		lines = append(lines, "AUTH PLAIN LOGIN")
	}

	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	if len(lines) == 0 {
		write("250 fake")
		return
	}
	// Go's textproto reader expects the first line of a multi-line reply to
	// carry the "250-" continuation marker as well.
	write("250-fake")
	for _, l := range lines {
		write("250-" + l)
	}
	write("250 ok")
}

// checkPlainAuth validates an "AUTH PLAIN <initial-response>" command against
// the fixed test credentials.
func (f *fakeSMTP) checkPlainAuth(cmd string) bool {
	parts := strings.SplitN(cmd, " ", 3)
	if len(parts) != 3 {
		return false
	}
	want := "\x00" + testUsername + "\x00" + testPassword
	if decodeB64(parts[2]) != want {
		return false
	}
	f.mu.Lock()
	f.session.authObserved = true
	f.session.authUser = testUsername
	f.mu.Unlock()
	return true
}

func (f *fakeSMTP) hostPort(t *testing.T) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(f.listener.Addr().String())
	require.NoError(t, err)
	return host, port
}

func (f *fakeSMTP) snapshot() fakeSMTPSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.session
}

func decodeB64(s string) string {
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	return string(dec)
}

func newTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// testRootPool builds a CertPool trusting the fake server's certificate.
func testRootPool(t *testing.T, cert tls.Certificate) *x509.CertPool {
	t.Helper()
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return pool
}

func testOptions(host, port string) Options {
	return Options{
		Host:    host,
		Port:    port,
		From:    "semaphore@example.com",
		To:      "ops@example.com",
		Subject: "build failed",
		Body:    "<p>task failed</p>",
	}
}

// TestSendMail_AnonymousOverSTARTTLS covers the company relay profile:
// STARTTLS advertised, AUTH absent. The message is delivered encrypted and
// without any authentication attempt.
func TestSendMail_AnonymousOverSTARTTLS(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{startTLS: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthAnonymous
	o.TLSMinVersion = "1.2"
	o.RootCAs = testRootPool(t, srv.tlsCert)

	require.NoError(t, SendMail(context.Background(), o))

	got := srv.snapshot()
	assert.True(t, got.tlsUpgraded, "connection must have been upgraded with STARTTLS")
	assert.False(t, got.authObserved, "no AUTH command may be sent in anonymous mode")
	assert.Contains(t, got.data, "task failed")
	assert.True(t, got.closed)
}

// TestSendMail_AnonymousOverImplicitTLS proves the same no-AUTH behaviour on a
// 465-style server where TLS is implicit.
func TestSendMail_AnonymousOverImplicitTLS(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{implicitTLS: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthAnonymous
	o.ImplicitTLS = true
	o.RootCAs = testRootPool(t, srv.tlsCert)

	require.NoError(t, SendMail(context.Background(), o))

	got := srv.snapshot()
	assert.False(t, got.authObserved)
	assert.Contains(t, got.data, "task failed")
}

// TestSendMail_PasswordOverSTARTTLS covers the AUTH profile: the client
// authenticates with PLAIN/LOGIN after the STARTTLS upgrade.
func TestSendMail_PasswordOverSTARTTLS(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{startTLS: true, auth: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthPassword
	o.Username = testUsername
	o.Password = testPassword
	o.TLSMinVersion = "1.2"
	o.RootCAs = testRootPool(t, srv.tlsCert)

	require.NoError(t, SendMail(context.Background(), o))

	got := srv.snapshot()
	assert.True(t, got.tlsUpgraded)
	assert.True(t, got.authObserved, "password mode must authenticate")
	assert.Equal(t, testUsername, got.authUser)
	assert.Contains(t, got.data, "task failed")
}

// TestSendMail_PasswordOverImplicitTLS covers AUTH against an implicit-TLS
// server.
func TestSendMail_PasswordOverImplicitTLS(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{implicitTLS: true, auth: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthPassword
	o.ImplicitTLS = true
	o.Username = testUsername
	o.Password = testPassword
	o.RootCAs = testRootPool(t, srv.tlsCert)

	require.NoError(t, SendMail(context.Background(), o))

	got := srv.snapshot()
	assert.True(t, got.authObserved)
	assert.Equal(t, testUsername, got.authUser)
	assert.Contains(t, got.data, "task failed")
}

// TestSendMail_AnonymousRefusesPlaintext proves TLS failure never degrades to
// plaintext: a server without STARTTLS rejects the anonymous send.
func TestSendMail_AnonymousRefusesPlaintext(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthAnonymous

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "STARTTLS")
	assert.NotContains(t, err.Error(), testPassword)
	assert.NotContains(t, err.Error(), testUsername)

	got := srv.snapshot()
	assert.False(t, got.tlsUpgraded)
	assert.Empty(t, got.data, "nothing may be delivered over plaintext")
}

// TestSendMail_PasswordRefusesPlaintext is the same no-downgrade guarantee for
// the password mode.
func TestSendMail_PasswordRefusesPlaintext(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{auth: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthPassword
	o.Username = testUsername
	o.Password = testPassword

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "STARTTLS")
	assert.NotContains(t, err.Error(), testPassword)

	got := srv.snapshot()
	assert.False(t, got.authObserved, "credentials must never be sent without TLS")
	assert.Empty(t, got.data)
}

// TestSendMail_ImplicitTLSHandshakeFailure proves a plain-SMTP server behind an
// implicit-TLS client fails the handshake instead of sending anything.
func TestSendMail_ImplicitTLSHandshakeFailure(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthAnonymous
	o.ImplicitTLS = true

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TLS handshake failed")
	assert.NotContains(t, err.Error(), testPassword)
}

// TestSendMail_PasswordWrongCredentials proves an AUTH failure is reported and
// the error never carries the submitted password.
func TestSendMail_PasswordWrongCredentials(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{startTLS: true, auth: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthPassword
	o.Username = testUsername
	o.Password = "wrong-password"
	o.RootCAs = testRootPool(t, srv.tlsCert)

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "authentication failed")
	assert.NotContains(t, err.Error(), "wrong-password")
	assert.NotContains(t, err.Error(), testPassword)
}

// TestSendMail_PasswordServerWithoutAuth proves a TLS-only relay offering no
// AUTH makes password mode fail loudly instead of silently delivering.
func TestSendMail_PasswordServerWithoutAuth(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{startTLS: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthPassword
	o.Username = testUsername
	o.Password = testPassword
	o.RootCAs = testRootPool(t, srv.tlsCert)

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "AUTH")
	assert.NotContains(t, err.Error(), testPassword)

	got := srv.snapshot()
	assert.True(t, got.tlsUpgraded)
	assert.False(t, got.authObserved)
	assert.Empty(t, got.data)
}

// TestSendMail_NoneIsExplicitPlaintext covers the legacy mode: delivery works
// against a plain server, with no TLS and no AUTH.
func TestSendMail_NoneIsExplicitPlaintext(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthNone

	require.NoError(t, SendMail(context.Background(), o))

	got := srv.snapshot()
	assert.False(t, got.tlsUpgraded)
	assert.False(t, got.authObserved)
	assert.Contains(t, got.data, "task failed")
}

// TestSendMail_UnknownMode guards the explicit mode switch.
func TestSendMail_UnknownMode(t *testing.T) {
	o := testOptions("127.0.0.1", "2525")
	o.Mode = AuthMode("bogus")

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown authentication mode")
}

// TestSendMail_EmptyHost guards the configuration path.
func TestSendMail_EmptyHost(t *testing.T) {
	o := testOptions("", "25")
	o.Mode = AuthAnonymous

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "host is empty")
}

// TestSendMail_PasswordMissingCredentials proves the mailer itself enforces
// the password-mode precondition instead of attempting an anonymous send.
func TestSendMail_PasswordMissingCredentials(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{startTLS: true})
	host, port := srv.hostPort(t)

	o := testOptions(host, port)
	o.Mode = AuthPassword
	o.RootCAs = testRootPool(t, srv.tlsCert)
	// Username/Password deliberately empty.

	err := SendMail(context.Background(), o)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires username and password")

	got := srv.snapshot()
	assert.True(t, got.tlsUpgraded, "TLS still happens before the precondition is checked at AUTH")
	assert.False(t, got.authObserved)
	assert.Empty(t, got.data)
}
