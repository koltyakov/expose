package client

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSplitEndpointsExitOnParentDeath(t *testing.T) {
	if dir := os.Getenv("EXPOSE_TEST_SPLIT_PARENT_DIR"); dir != "" {
		_, server, client := startSplitDownload(t, dir, "ws", []byte("ready"))
		// Only report PIDs after a download through both endpoints succeeded.
		fmt.Println(server.pid, client.pid)
		select {} // the supervising test kills this parent without running cleanup
	}

	parent := exec.Command(os.Args[0], "-test.run=^TestSplitEndpointsExitOnParentDeath$", "-test.timeout=30s")
	parent.Env = append(os.Environ(), "EXPOSE_TEST_SPLIT_PARENT_DIR="+t.TempDir(), "EXPOSE_BENCH_PROFILE=")
	parent.Stderr = os.Stderr
	ready, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Process.Kill(); _ = parent.Wait() })
	var pids [2]int
	if _, err := fmt.Fscan(ready, &pids[0], &pids[1]); err != nil {
		t.Fatalf("endpoint startup: %v", err)
	}
	// A readable pidfd means exit, even if PID 1 has not reaped the
	// orphan yet. It also makes failure cleanup safe against PID reuse.
	var children []int
	for _, pid := range pids {
		fd, err := unix.PidfdOpen(pid, 0)
		if errors.Is(err, unix.ENOSYS) {
			t.Skip("observing process exit with pidfds requires Linux 5.3+")
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			_ = unix.Close(fd)
		})
		children = append(children, fd)
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	for i, fd := range children {
		deadline := time.Now().Add(3 * time.Second)
		for {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, max(0, int(time.Until(deadline).Milliseconds())))
			if errors.Is(err, unix.EINTR) && time.Now().Before(deadline) {
				continue
			}
			if err != nil || n != 1 || fds[0].Revents&unix.POLLIN == 0 {
				t.Errorf("endpoint %d did not exit after parent SIGKILL (poll: %d, %v)", pids[i], n, err)
			}
			break
		}
	}
}
