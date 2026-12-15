//go:build unix

package mobilereverse

import (
	"os"
	"os/exec"
	"syscall"
)

// setProcessGroup puts a tool process in its own process group so a shell
// wrapper (jadx, apktool, apksigner) cannot leave a JVM child running after
// the job is cancelled or times out.
func setProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func killProcessGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return os.ErrProcessDone
	}
	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if err == syscall.ESRCH {
		return os.ErrProcessDone
	}
	return err
}
