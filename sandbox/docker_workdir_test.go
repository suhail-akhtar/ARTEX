package sandbox

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// execCountingDocker counts the exec creates that reach the engine.
type execCountingDocker struct {
	captureExecDocker
	execs atomic.Int32
}

func (f *execCountingDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/exec") {
		f.execs.Add(1)
	}
	f.captureExecDocker.ServeHTTP(w, r)
}

// A run directory the panel created but the runner cannot see means the two do
// not share the task workspace. The command must not reach Docker (whose OCI
// chdir error names no cause), and the result must say what to fix.
func TestDockerExecReportsAWorkspaceTheRunnerDoesNotShare(t *testing.T) {
	skipIfNotLinux(t)
	f := &execCountingDocker{}
	b := newCountingBackend(t, f)
	ctx := context.Background()
	taskDir := filepath.Join(b.cfg.WorkspaceRoot, "t-workdir")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	req := ExecRequest{Argv: []string{"true"}, Workdir: "/workspace/i18", TimeoutMS: 5000}

	res, err := b.Exec(ctx, "t-workdir", req)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.ExitCode != 126 || !strings.Contains(res.Stderr, "do not mount the same task workspace") ||
		!strings.Contains(res.Stderr, "/workspace/i18") || !strings.Contains(res.Stderr, "Creating the directory by hand does not fix this") {
		t.Fatalf("result = %+v, want exit 126 and a stderr that names the unshared workspace", res)
	}
	if n := f.execs.Load(); n != 0 {
		t.Fatalf("%d exec(s) reached the engine for a missing working directory", n)
	}

	// Once the workspace is shared, the same command runs.
	if err := os.Mkdir(filepath.Join(taskDir, "i18"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err = b.Exec(ctx, "t-workdir", req)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exec in an existing directory = %+v, %v", res, err)
	}
	if n := f.execs.Load(); n != 1 {
		t.Fatalf("%d exec(s) reached the engine, want 1", n)
	}
}

func newCountingBackend(t *testing.T, f *execCountingDocker) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	ws, au := t.TempDir(), t.TempDir()
	return NewDockerBackend(DockerConfig{SocketPath: sock, WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: au, HostAuditRoot: au})
}

func TestMissingWorkdir(t *testing.T) {
	ws := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: t.TempDir()})
	taskDir := filepath.Join(ws, "7")

	// The runner does not see the task workspace at all: nothing to compare.
	if msg := b.missingWorkdir("7", "/workspace/i1"); msg != "" {
		t.Fatalf("no task dir: %q", msg)
	}
	if err := os.MkdirAll(filepath.Join(taskDir, "i1", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(taskDir, "i1"), filepath.Join(taskDir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"", "/workspace", "/workspace/", "/workspace/.", "/workspace/i1", "/workspace/i1/sub", "/workspace/link"} {
		if msg := b.missingWorkdir("7", dir); msg != "" {
			t.Fatalf("%q reported missing: %s", dir, msg)
		}
	}
	for _, dir := range []string{"/workspace/i2", "/workspace/i1/nope"} {
		if msg := b.missingWorkdir("7", dir); msg == "" || !strings.Contains(msg, "task 7") {
			t.Fatalf("%q not reported: %q", dir, msg)
		}
	}
}
