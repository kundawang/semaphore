package jwt

import (
	"strconv"
	"strings"
)

// ProjectIssuer builds the stable, per-project issuer identifier stamped into
// every task JWT. It is derived from the instance issuer base (the
// `jwt.issuer` config, falling back to the public web root) and the immutable
// project primary key:
//
//	<base>/project/<projectID>   when base is non-empty
//	semaphore:project:<projectID> when base is empty
//
// The project id is the database primary key, which never changes when a
// project is renamed, so the issuer stays stable for the whole life of the
// project and two projects in one instance never share an issuer. The project
// display name is deliberately not part of the identifier: it is mutable and
// must not become a policy key.
func ProjectIssuer(base string, projectID int) string {
	base = strings.TrimSpace(base)
	base = strings.TrimRight(base, "/")
	id := strconv.Itoa(projectID)
	if base == "" {
		return URNProjectIssuerPrefix + id
	}
	return base + ProjectIssuerPathPrefix + id
}

// URNProjectIssuerPrefix is the scheme/prefix of the fallback issuer used
// when no issuer base is configured.
const URNProjectIssuerPrefix = "semaphore:project:"

// ProjectIssuerPathPrefix is the path segment appended to the issuer base.
const ProjectIssuerPathPrefix = "/project/"

// ParseProjectIssuer extracts the project id from an issuer produced by
// ProjectIssuer. It returns ok=false for issuers in any other shape — in
// particular the bare instance base / the legacy global issuer — so callers
// can tell a per-project issuer from an un-scoped one.
func ParseProjectIssuer(issuer string) (projectID int, ok bool) {
	if strings.HasPrefix(issuer, URNProjectIssuerPrefix) {
		idPart := strings.TrimPrefix(issuer, URNProjectIssuerPrefix)
		if strings.ContainsAny(idPart, ":/?#") {
			return 0, false
		}
		id, err := strconv.Atoi(idPart)
		if err != nil || id <= 0 {
			return 0, false
		}
		return id, true
	}

	idx := strings.LastIndex(issuer, ProjectIssuerPathPrefix)
	if idx < 0 {
		return 0, false
	}
	idPart := issuer[idx+len(ProjectIssuerPathPrefix):]
	// The project id is the final path segment: no further path, query or
	// fragment is allowed.
	if idPart == "" || strings.ContainsAny(idPart, "/?#") {
		return 0, false
	}
	id, err := strconv.Atoi(idPart)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}
