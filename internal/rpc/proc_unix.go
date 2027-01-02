//go:build !windows

package rpc

import (
	"os/exec"
	"syscall"
)

// tree is a server and every process it starts, held in one process group.
type tree struct{ cmd *exec.Cmd }

func startTree(cmd *exec.Cmd) (*tree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &tree{cmd}, nil
}

func (t *tree) kill() {
	_ = syscall.Kill(-t.cmd.Process.Pid, syscall.SIGKILL)
	_ = t.cmd.Process.Kill()
}

func (t *tree) close() {}
