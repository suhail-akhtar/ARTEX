package server

import (
	"context"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The quiet-mode switch, a retarget and a parent link change a published task
// while the API and the planner read it. Run with -race: every write must be
// synchronized with those reads.
func TestTaskFieldsChangedMidRunAreSynchronized(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("field race", "Audit http://race-old.example.test/", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	const rounds = 20
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { // operator toggles quiet mode mid-run
		defer wg.Done()
		for i := range rounds {
			quiet := i%2 == 0
			if _, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{PlanQuietMode: &quiet}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() { // operator retargets the task back and forth
		defer wg.Done()
		hosts := []string{"race-old.example.test", "race-new.example.test"}
		for i := range rounds {
			from, to := hosts[i%2], hosts[(i+1)%2]
			if _, _, err := s.RetargetTask(ctx, task.ID, from, "http://"+to+"/"); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() { // orchestration links the task to its parent
		defer wg.Done()
		for range rounds {
			m.SetTaskParentRef(task, "1")
		}
	}()
	go func() { // API and planner reads
		defer wg.Done()
		for range rounds * 5 {
			dto := taskDTO(task, "")
			_ = dto.Goal
			_ = dto.PlanQuietMode
			_ = task.goal()
			_ = task.planQuietMode()
			_ = task.parentRef()
		}
	}()
	wg.Wait()

	if got := task.parentRef(); got != "1" {
		t.Fatalf("parent ref = %q, want 1", got)
	}
}
