//go:build !linux

package traffic

// LoopbackClientIs needs the socket table of Linux. Without it the answer is no.
func LoopbackClientIs(_, _ string, _ uint32) bool { return false }
