//go:build windows

package tasks

import "strings"

// envKeyEqual compares environment variable names. On Windows environment
// variable names are case-insensitive, so OPERATOR and operator are the same
// variable and every spelling of the controlled name must be removed.
func envKeyEqual(a, b string) bool {
	return strings.EqualFold(a, b)
}
