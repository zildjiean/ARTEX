//go:build !unix

package server

import "os/exec"

const envExecHome = "ARTEX_EXEC_HOME"

func uidHasAccount(uint32) bool { return false }

func (id *browserIdentity) give(uint32, string) error        { return nil }
func (id *browserIdentity) takeProfile(string, string) error { return nil }
func (id *browserIdentity) leaveProfile(string, string)      {}

func ownProcessGroup(*exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
