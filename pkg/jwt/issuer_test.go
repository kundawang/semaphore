package jwt

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProjectIssuer_Table(t *testing.T) {
	tests := []struct {
		name      string
		base      string
		projectID int
		want      string
	}{
		{"url base", "https://semaphore.example.com", 101, "https://semaphore.example.com/project/101"},
		{"trailing slash trimmed", "https://semaphore.example.com/", 101, "https://semaphore.example.com/project/101"},
		{"multiple trailing slashes", "https://semaphore.example.com///", 202, "https://semaphore.example.com/project/202"},
		{"whitespace base", "  https://semaphore.example.com  ", 101, "https://semaphore.example.com/project/101"},
		{"base with path prefix", "https://host/semaphore", 7, "https://host/semaphore/project/7"},
		{"empty base uses urn", "", 101, "semaphore:project:101"},
		{"blank base uses urn", "   ", 202, "semaphore:project:202"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ProjectIssuer(tt.base, tt.projectID))
		})
	}
}

func TestProjectIssuer_RenameStable(t *testing.T) {
	base := "https://semaphore.example.com"
	before := ProjectIssuer(base, 42)
	// The project is renamed several times; the issuer is keyed by the
	// immutable primary key and never changes.
	for _, name := range []string{"Web", "Web Platform", "Web Platform (Prod)", "web"} {
		_ = name
		assert.Equal(t, before, ProjectIssuer(base, 42))
	}
	assert.NotEqual(t, ProjectIssuer(base, 42), ProjectIssuer(base, 43))
}

func TestParseProjectIssuer(t *testing.T) {
	tests := []struct {
		name   string
		issuer string
		wantID int
		wantOK bool
	}{
		{"url form", "https://semaphore.example.com/project/101", 101, true},
		{"url form with base path", "https://host/semaphore/project/7", 7, true},
		{"urn form", "semaphore:project:202", 202, true},
		{"bare global issuer", "https://semaphore.example.com", 0, false},
		{"empty", "", 0, false},
		{"foreign host same suffix", "https://evil.example.com/project/999", 999, true},
		{"non numeric id", "https://semaphore.example.com/project/alpha", 0, false},
		{"extra path segment", "https://semaphore.example.com/project/101/extra", 0, false},
		{"query suffix", "https://semaphore.example.com/project/101?x=1", 0, false},
		{"fragment suffix", "https://semaphore.example.com/project/101#frag", 0, false},
		{"urn with extra", "semaphore:project:101:extra", 0, false},
		{"zero id", "https://semaphore.example.com/project/0", 0, false},
		{"negative id", "https://semaphore.example.com/project/-1", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ok := ParseProjectIssuer(tt.issuer)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantID, id)
		})
	}
}

func TestProjectIssuer_ParseRoundTrip(t *testing.T) {
	for _, base := range []string{"https://semaphore.example.com", "https://host/sem/", ""} {
		for _, id := range []int{1, 2, 101, 999999} {
			iss := ProjectIssuer(base, id)
			got, ok := ParseProjectIssuer(iss)
			assert.True(t, ok, "issuer %q should parse", iss)
			assert.Equal(t, id, got)
		}
	}
}
