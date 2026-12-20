package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

// A panic inside the WebFetch call path ends that call with an error result,
// as for every other tool, instead of taking the process down.
func TestWebFetchPanicIsContained(t *testing.T) {
	prev := egressGovernor
	egressGovernor = func() *egress.Governor { panic("parser blew up") }
	t.Cleanup(func() { egressGovernor = prev })

	tool := NewWebFetchTool(context.Background(), "", "")
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("WebFetch panic escaped the tool: %v", r)
		}
	}()
	res, err := tool.Call(context.Background(), []byte(`{"url":"http://example.test/","prompt":"x"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "internal error") {
		t.Fatalf("WebFetch result = %q (IsError %v, err %v), want an internal-error result", res.Flatten(), res.IsError, err)
	}
}
