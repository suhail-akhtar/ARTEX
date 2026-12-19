package db

import (
	"testing"
)

// An asset writer that already holds the assets table lock and then links a new
// asset to the task being deleted must not deadlock with the deletion. The link
// trigger's foreign-key check needs a key-share lock on the task row, so the
// deletion must not hold that row while it waits for the assets lock.
func TestDeleteTaskDoesNotDeadlockWithAssetWriter(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	first, second, host, rootAssetID := createTaskDeleteRaceFixture(t, d)
	unrelated := "https://" + host + "/unrelated"
	linked := "https://" + host + "/linked"
	t.Cleanup(func() {
		_ = d.DeleteTask(first.ID)
		_ = d.DeleteTask(second.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1 OR url=ANY($2)`, rootAssetID, []string{unrelated, linked})
	})

	writer, _ := openTaskDeleteTestDB(t, dsn)
	writerTx, err := writer.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer writerTx.Rollback()
	// Take the assets table lock (ROW EXCLUSIVE) with a write that touches
	// neither task.
	if _, err := writerTx.Exec(`
INSERT INTO assets(type, url, service_type, domain)
VALUES ('service', $1, 'http', $2)`, unrelated, host); err != nil {
		t.Fatal(err)
	}

	deleter, deleterPID := openTaskDeleteTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() {
		_, deleteErr := deleter.DeleteTaskCascadePrepared(first.ID, true, false, false, nil)
		deleteDone <- deleteErr
	}()
	if err := waitForTaskDeleteBlock(d, deleterPID, deleteDone); err != nil {
		t.Fatal(err)
	}

	// The same writer now links a new asset to the task under deletion.
	if _, err := writerTx.Exec(`
INSERT INTO assets(type, url, service_type, domain, task_ids)
VALUES ('service', $1, 'http', $2, ARRAY[$3]::bigint[])`, linked, host, first.ID); err != nil {
		t.Fatalf("asset write failed while the task was being deleted: %v", err)
	}
	if err := writerTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := waitForTaskDeleteResult(deleteDone); err != nil {
		t.Fatalf("task deletion failed: %v", err)
	}
	var left int
	if err := d.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, first.ID).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("task %d still exists after deletion", first.ID)
	}
}
