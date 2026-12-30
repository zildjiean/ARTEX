//go:build !unix

package traffic

// diskFree is not known here; the run then goes by its other limits.
func diskFree(string) (int64, bool) { return 0, false }
