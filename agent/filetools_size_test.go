package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The file tools run in the server process: a file far larger than they read
// is refused, not loaded into memory.
func TestConfinedFileToolsRefuseHugeFiles(t *testing.T) {
	f := newConfinedFixture(t)
	big := filepath.Join(f.work, "big.bin")
	fh, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse: cheap on disk, but a read would allocate all of it.
	if err := fh.Truncate(2 << 30); err != nil {
		fh.Close()
		t.Skipf("sparse file not supported here: %v", err)
	}
	fh.Close()

	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, tool := range []string{"Read", "Edit"} {
		in := map[string]any{"file_path": "big.bin"}
		if tool == "Edit" {
			in["old_string"], in["new_string"] = "x", "y"
		}
		res := f.call(t, tool, in)
		if !res.IsError || !strings.Contains(res.Flatten(), "larger than") {
			t.Fatalf("%s on a 2 GiB file = %q (error %v), want a size refusal", tool, res.Flatten(), res.IsError)
		}
	}
	if res := f.call(t, "Grep", map[string]any{"pattern": "anything"}); res.IsError {
		t.Fatalf("Grep over a directory holding the big file failed: %q", res.Flatten())
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 256<<20 {
		t.Fatalf("the tools allocated %d MiB for a file they should have refused", grew>>20)
	}
}
