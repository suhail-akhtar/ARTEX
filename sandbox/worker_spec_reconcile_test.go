package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A recovered worker created under other worker settings (here /dev/kvm,
// since turned off) is replaced at the task's next command instead of being
// adopted with the settings it was created with.
func TestDockerReplacesWorkerCreatedWithOtherSettings(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	old := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root, WorkerKVM: true})
	labels := func(component, spec string) map[string]string {
		m := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: component, LabelLandlock: b.LandlockMode()}
		if spec != "" {
			m[labelWorkerSpec] = spec
		}
		return m
	}
	var oldWorkerDeleted, workerCreated atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /containers/json":
			_ = json.NewEncoder(w).Encode([]any{
				map[string]any{"Id": "old-worker", "State": "running", "Labels": labels(ComponentWorker, old.workerSpecFingerprint())},
			})
		case "GET /networks/artex-task-t1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels(ComponentWorker, "")})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/old-worker":
			oldWorkerDeleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /containers/artex-egress-t1", "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			switch name := r.URL.Query().Get("name"); name {
			case "artex-worker-t1":
				workerCreated.Store(true)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "new-worker"})
			case "artex-egress-t1":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "new-proxy"})
			default:
				http.Error(w, "unexpected container "+name, http.StatusBadRequest)
			}
		case "POST /containers/new-proxy/start", "POST /containers/new-worker/start", "POST /containers/old-worker/start":
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/old-worker/json":
			_, _ = w.Write([]byte(`{"HostConfig":{"ExtraHosts":[]}}`))
		case "GET /containers/new-proxy/json":
			_, _ = w.Write([]byte(`{"NetworkSettings":{"Networks":{"artex-task-t1":{"IPAddress":"172.29.0.5"}}}}`))
		case "POST /containers/new-worker/exec", "POST /containers/old-worker/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	_, _ = b.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if !oldWorkerDeleted.Load() || !workerCreated.Load() {
		t.Fatalf("worker created with /dev/kvm was adopted after KVM was turned off (deleted=%v created=%v)", oldWorkerDeleted.Load(), workerCreated.Load())
	}
}
