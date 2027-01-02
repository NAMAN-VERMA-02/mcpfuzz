package rpc

import (
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObject          = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = kernel32.NewProc("TerminateJobObject")
	procNtResumeProcess          = syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess")
)

const (
	createSuspended                   = 0x00000004
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
)

// extendedLimits is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type extendedLimits struct {
	perProcessUserTimeLimit int64
	perJobUserTimeLimit     int64
	limitFlags              uint32
	minimumWorkingSetSize   uintptr
	maximumWorkingSetSize   uintptr
	activeProcessLimit      uint32
	affinity                uintptr
	priorityClass           uint32
	schedulingClass         uint32
	ioInfo                  [6]uint64
	processMemoryLimit      uintptr
	jobMemoryLimit          uintptr
	peakProcessMemoryUsed   uintptr
	peakJobMemoryUsed       uintptr
}

// tree is a server and every process it starts, held in one job object. Ending the job
// ends them all, including helpers whose parent has already exited, which `taskkill /T`
// cannot find. Windows also ends the job if mcpfuzz itself is killed.
type tree struct {
	mu  sync.Mutex
	job syscall.Handle
}

// startTree starts cmd suspended, so that it cannot start anything before it is in the job.
func startTree(cmd *exec.Cmd) (*tree, error) {
	h, _, err := procCreateJobObject.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("creating a job object: %w", err)
	}
	t := &tree{job: syscall.Handle(h)}
	limits := extendedLimits{limitFlags: jobObjectLimitKillOnJobClose}
	if ok, _, err := procSetInformationJobObject.Call(h, jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); ok == 0 {
		t.close()
		return nil, fmt.Errorf("limiting the job object: %w", err)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createSuspended}
	if err := cmd.Start(); err != nil {
		t.close()
		return nil, err
	}
	var jobErr error
	err = cmd.Process.WithHandle(func(p uintptr) {
		if ok, _, err := procAssignProcessToJobObject.Call(h, p); ok == 0 {
			jobErr = fmt.Errorf("putting the server in a job object: %w", err)
		} else if status, _, _ := procNtResumeProcess.Call(p); status != 0 {
			jobErr = fmt.Errorf("resuming the server: NTSTATUS %#x", status)
		}
	})
	if err = firstErr(err, jobErr); err != nil {
		_ = cmd.Process.Kill() // it never ran, so it has no children
		_ = cmd.Wait()
		t.close()
		return nil, err
	}
	return t, nil
}

func (t *tree) kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(t.job), 1)
	}
}

// close ends whatever is left and releases the job.
func (t *tree) close() {
	t.kill()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job != 0 {
		_ = syscall.CloseHandle(t.job)
		t.job = 0
	}
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}
