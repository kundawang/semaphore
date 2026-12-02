package mailer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"text/template"
	"time"

	"github.com/semaphoreui/semaphore/pkg/tz"
	"github.com/semaphoreui/semaphore/util"
)

const (
	mailerBase = "MIME-version: 1.0\r\n" +
		"Content-Type: text/html; charset=UTF-8\r\n" +
		//"Content-Transfer-Encoding: quoted-printable\r\n" +
		"Date: {{ .Date }}\r\n" +
		"To: {{ .To }}\r\n" +
		"From: {{ .From }}\r\n" +
		"Subject: {{ .Subject }}\r\n\r\n" +
		"{{ .Body }}"

	// defaultTimeout bounds the whole SMTP exchange so a dead relay cannot pin
	// the caller (a task alert goroutine) indefinitely.
	defaultTimeout = 15 * time.Second
)

var r = strings.NewReplacer(
	"\r\n", "",
	"\r", "",
	"\n", "",
	"%0a", "",
	"%0d", "",
)

// AuthMode selects how the SMTP server is authenticated against.
type AuthMode string

const (
	// AuthPassword authenticates with Username/Password (AUTH PLAIN/LOGIN)
	// over an encrypted connection.
	AuthPassword AuthMode = "password"
	// AuthAnonymous sends without credentials over an encrypted connection.
	// TLS is mandatory: if it cannot be negotiated, sending fails instead of
	// falling back to plaintext.
	AuthAnonymous AuthMode = "anonymous"
	// AuthNone sends without TLS or authentication. This is the legacy
	// unencrypted mode and must be selected explicitly.
	AuthNone AuthMode = "none"
)

// Options describes one message and the server it goes through.
type Options struct {
	// Host and Port of the SMTP server.
	Host string
	Port string

	// Mode is the authentication/encryption mode selected by configuration.
	Mode AuthMode

	// ImplicitTLS uses TLS from the first byte (port 465 style). When false,
	// TLS is negotiated with STARTTLS after EHLO. Ignored for Mode == AuthNone.
	ImplicitTLS bool

	// Username and Password are used only for Mode == AuthPassword.
	Username string
	Password string

	// TLSMinVersion is "1.0" .. "1.3"; empty means 1.2.
	TLSMinVersion string

	From    string
	To      string
	Subject string
	Body    string

	// RootCAs overrides the pool used to verify the server certificate.
	// nil keeps the system pool. Exposed for tests with private CAs.
	RootCAs *x509.CertPool
}

func parseTlsVersion(version string) (uint16, error) {
	switch version {
	case "", "1.2":
		return tls.VersionTLS12, nil
	case "1.0":
		return tls.VersionTLS10, nil
	case "1.1":
		return tls.VersionTLS11, nil
	case "1.3":
		return tls.VersionTLS13, nil
	}

	return 0, fmt.Errorf("unsupported TLS version %s", version)
}

// Send sends the mail using the server-wide SMTP configuration. Both task
// failure notifications and the test notification go through this single
// selection logic, so the chosen authentication/encryption mode can never
// diverge between them.
func Send(
	from,
	to,
	subject string,
	content string,
) error {
	if util.Config == nil {
		return errors.New("mailer: configuration is not initialised")
	}

	return SendMail(context.Background(), optionsFromConfig(from, to, subject, content))
}

// optionsFromConfig renders the Options that Send would use. It exists so the
// configuration-to-mode selection is unit-testable without a certificate the
// system pool trusts.
func optionsFromConfig(from, to, subject, content string) Options {
	mode := AuthMode(util.Config.EmailAuthMode())

	opts := Options{
		Host:          util.Config.EmailHost,
		Port:          util.Config.EmailPort,
		Mode:          mode,
		ImplicitTLS:   util.Config.EmailTls,
		TLSMinVersion: util.Config.EmailTlsMinVersion,
		From:          from,
		To:            to,
		Subject:       subject,
		Body:          content,
	}

	// Credentials are attached only in the password mode, so the anonymous
	// and plaintext paths cannot leak them even if the exchange changes.
	if mode == AuthPassword {
		opts.Username = util.Config.EmailUsername
		opts.Password = util.Config.EmailPassword
	}

	return opts
}

// SendMail sends one message according to o.Mode. All errors are returned
// without credential values.
func SendMail(ctx context.Context, o Options) error {
	if strings.TrimSpace(o.Host) == "" {
		return errors.New("mailer: SMTP host is empty")
	}
	if o.Port == "" {
		o.Port = "25"
	}
	switch o.Mode {
	case AuthPassword, AuthAnonymous, AuthNone:
	default:
		return fmt.Errorf("mailer: unknown authentication mode %q", o.Mode)
	}

	from := r.Replace(o.From)
	to := r.Replace(o.To)

	body, err := render(from, to, r.Replace(o.Subject), o.Body)
	if err != nil {
		return err
	}

	tlsVersion, err := parseTlsVersion(o.TLSMinVersion)
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: false,
		ServerName:         o.Host,
		MinVersion:         tlsVersion,
		RootCAs:            o.RootCAs,
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(o.Host, o.Port))
	if err != nil {
		return fmt.Errorf("mailer: connect to SMTP server: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	// Implicit TLS (465): the handshake happens before any SMTP command. A
	// failed handshake closes the connection; nothing is sent in plaintext.
	if o.Mode != AuthNone && o.ImplicitTLS {
		tlsConn := tls.Client(conn, tlsConfig)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("mailer: TLS handshake failed: %w", err)
		}
		conn = tlsConn
	}

	c, err := smtp.NewClient(conn, o.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("mailer: SMTP handshake failed: %w", err)
	}
	defer c.Close() //nolint:errcheck

	// STARTTLS for password and anonymous modes. The upgrade is mandatory:
	// if the server does not advertise STARTTLS, or the upgrade fails, the
	// message is never delivered over plaintext.
	if o.Mode != AuthNone && !o.ImplicitTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("mailer: server does not support STARTTLS, refusing to send over an unencrypted connection")
		}
		if err = c.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("mailer: STARTTLS negotiation failed: %w", err)
		}
	}

	switch o.Mode {
	case AuthPassword:
		// Re-assert the credentials here so a caller that populated
		// Username/Password while selecting another mode can never authenticate.
		if o.Username == "" || o.Password == "" {
			return errors.New("mailer: password authentication mode requires username and password")
		}
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("mailer: server does not support SMTP authentication (AUTH)")
		}
		if err = c.Auth(PlainOrLoginAuth(o.Username, o.Password, o.Host)); err != nil {
			return fmt.Errorf("mailer: SMTP authentication failed: %w", err)
		}
	case AuthAnonymous:
		// No AUTH command is ever issued.
	case AuthNone:
		// Legacy unencrypted, unauthenticated path; nothing to do.
	}

	if err = c.Mail(from); err != nil {
		return fmt.Errorf("mailer: MAIL FROM rejected: %w", err)
	}
	if err = c.Rcpt(to); err != nil {
		return fmt.Errorf("mailer: RCPT TO rejected: %w", err)
	}

	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mailer: DATA rejected: %w", err)
	}
	if _, err = body.WriteTo(w); err != nil {
		_ = w.Close()
		return fmt.Errorf("mailer: writing message body failed: %w", err)
	}
	if err = w.Close(); err != nil {
		return fmt.Errorf("mailer: message body rejected: %w", err)
	}

	if err = c.Quit(); err != nil {
		return fmt.Errorf("mailer: closing connection failed: %w", err)
	}

	return nil
}

func render(from, to, subject, content string) (*bytes.Buffer, error) {
	body := bytes.NewBufferString("")
	tpl, err := template.New("").Parse(mailerBase)
	if err != nil {
		return nil, err
	}

	err = tpl.Execute(body, struct {
		Date    string
		To      string
		From    string
		Subject string
		Body    string
	}{
		Date:    tz.Now().Format(time.RFC1123),
		To:      to,
		From:    from,
		Subject: subject,
		Body:    content,
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}
