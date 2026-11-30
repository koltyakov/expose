package client

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestSplitEndpointsExitOnParentDeath(t *testing.T) {
	if dir := os.Getenv("EXPOSE_TEST_SPLIT_PARENT_DIR"); dir != "" {
		_, server, client := startSplitDownload(t, dir, "ws", []byte("ready"))
		// Only report PIDs after a download through both endpoints succeeded.
		fmt.Println(server.pid, client.pid)
		select {} // the supervising test kills this parent without running cleanup
	}

	parent := exec.Command(os.Args[0], "-test.run=^TestSplitEndpointsExitOnParentDeath$", "-test.timeout=30s")
	parent.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	parent.Env = append(os.Environ(), "EXPOSE_TEST_SPLIT_PARENT_DIR="+t.TempDir(), "EXPOSE_BENCH_PROFILE=")
	parent.Stderr = os.Stderr
	ready, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Only after the assertions: clean up surviving children on failure.
		// We own this group and have not reaped its leader, so its ID cannot
		// have been reused for an unrelated group.
		_ = syscall.Kill(-parent.Process.Pid, syscall.SIGKILL)
		_ = parent.Wait()
	})
	var pids [2]int
	if _, err := fmt.Fscan(ready, &pids[0], &pids[1]); err != nil {
		t.Fatalf("endpoint startup: %v", err)
	}
	// Open the process directories before killing the parent. Relative
	// lookups stay tied to these processes even if a numeric PID is reused.
	// This also works when a container denies pidfd_open.
	var children []*os.Root
	for _, pid := range pids {
		child, err := os.OpenRoot(fmt.Sprintf("/proc/%d", pid))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Close() })
		if splitProcessExited(t, child) {
			t.Fatalf("endpoint %d exited before parent SIGKILL", pid)
		}
		children = append(children, child)
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	for i, child := range children {
		deadline := time.Now().Add(3 * time.Second)
		for !splitProcessExited(t, child) {
			if time.Now().After(deadline) {
				t.Errorf("endpoint %d did not exit after parent SIGKILL", pids[i])
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func splitProcessExited(t *testing.T, child *os.Root) bool {
	t.Helper()
	stat, err := child.ReadFile("stat")
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return true // reaped
	}
	if err != nil {
		t.Fatal(err)
	}
	// The state follows the command name, which may itself contain ')'.
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 || end+2 >= len(stat) || stat[end+1] != ' ' {
		t.Fatalf("invalid process stat: %q", stat)
	}
	return stat[end+2] == 'Z' || stat[end+2] == 'X'
}
