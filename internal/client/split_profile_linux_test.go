package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A private inherited socket brackets the measured requests in each child.
// No profiling listener is exposed, and killing the fixture won't truncate
// a successful capture because "stop" waits for files to be closed.
type splitProfiler struct {
	conn net.Conn
	role string
}

func attachSplitProfiler(t *testing.T, cmd *exec.Cmd, role string) *splitProfiler {
	t.Helper()
	mode := os.Getenv("EXPOSE_BENCH_PROFILE")
	if mode == "" {
		return nil
	}
	if mode != "cpu" && mode != "allocs" {
		t.Fatalf("unknown profile mode %q", mode)
	}
	root := os.Getenv("EXPOSE_BENCH_PROFILE_DIR")
	if !filepath.IsAbs(root) {
		t.Fatal("EXPOSE_BENCH_PROFILE_DIR must be absolute")
	}
	dir := filepath.Join(root, t.Name(), role)
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	} // never overwrite a capture
	cmd.Env = append(cmd.Env, "EXPOSE_BENCH_PROFILE="+mode, "EXPOSE_BENCH_PROFILE_DIR="+dir)
	if mode == "allocs" {
		cmd.Args = append(cmd.Args, "-test.memprofilerate=65536")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(pair[0]), "profile-parent")
	child := os.NewFile(uintptr(pair[1]), "profile-child")
	t.Cleanup(func() { _ = child.Close() })
	conn, err := net.FileConn(parent)
	_ = parent.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cmd.ExtraFiles = []*os.File{child}
	return &splitProfiler{conn: conn, role: role}
}

type splitProfileReply struct {
	Error          string
	Bytes, Objects uint64
}

func (p *splitProfiler) command(t *testing.T, op string) {
	t.Helper()
	if p == nil {
		return
	}
	if err := p.conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(p.conn).Encode(op); err != nil {
		t.Fatal(err)
	}
	var reply splitProfileReply
	if err := json.NewDecoder(p.conn).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	if reply.Error != "" {
		t.Fatal(reply.Error)
	}
	if op == "stop" && os.Getenv("EXPOSE_BENCH_PROFILE") == "allocs" {
		t.Logf("ALLOCS,%s,%d,%d", p.role, reply.Bytes, reply.Objects)
	}
}

func serveSplitProfile(mode, role string) {
	control := os.NewFile(3, "profile-control")
	defer func() { _ = control.Close() }()
	dir := os.Getenv("EXPOSE_BENCH_PROFILE_DIR")
	var first, last runtime.MemStats
	var cpu *os.File
	dec, enc := json.NewDecoder(control), json.NewEncoder(control)
	for _, expected := range []string{"start", "stop"} {
		var op string
		if err := dec.Decode(&op); err != nil {
			return
		}
		var err error
		var reply splitProfileReply
		switch {
		case op != expected:
			err = fmt.Errorf("%s: expected profile %s, got %s", role, expected, op)
		case mode == "cpu" && op == "start":
			cpu, err = os.Create(filepath.Join(dir, "cpu.pprof"))
			if err == nil {
				err = pprof.StartCPUProfile(cpu)
			}
		case mode == "cpu":
			pprof.StopCPUProfile()
			err = cpu.Close()
		case op == "start":
			err = writeSplitAllocs(dir, "before")
			runtime.ReadMemStats(&first)
		default:
			runtime.ReadMemStats(&last)
			reply.Bytes, reply.Objects = last.TotalAlloc-first.TotalAlloc, last.Mallocs-first.Mallocs
			err = writeSplitAllocs(dir, "after")
		}
		if err != nil {
			reply.Error = err.Error()
		}
		if enc.Encode(reply) != nil || err != nil {
			return
		}
	}
}

func writeSplitAllocs(dir, phase string) error {
	// Publish allocation samples made since the last GC, including objects
	// already freed. Both snapshots use the same process and sampling rate.
	runtime.GC()
	runtime.GC()
	f, err := os.Create(filepath.Join(dir, "allocs-"+phase+".pprof"))
	if err != nil {
		return err
	}
	return errors.Join(pprof.Lookup("allocs").WriteTo(f, 0), f.Close())
}
