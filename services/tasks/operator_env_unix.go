//go:build !windows

package tasks

// envKeyEqual compares environment variable names. On POSIX names are
// case-sensitive.
func envKeyEqual(a, b string) bool {
	return a == b
}
