package db

import (
	"context"
	"testing"
)

// Retargeting a task from one IP to another moves its operator-approved ip
// scope row: the old address must not stay approved, and the new one must be
// an ip row the egress grants and IP coverage match.
func TestRetargetTaskMovesIPScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("retarget ip", "Find the flag on http://10.20.0.1:3000/", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1,'ip','10.20.0.1/32','manual',TRUE)`, task.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := d.RetargetTask(context.Background(), task.ID, "10.20.0.1:3000", "http://10.20.0.2:3000/"); err != nil {
		t.Fatal(err)
	}

	rows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), approved_by_operator FROM task_scope WHERE task_id=$1 ORDER BY id`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var kind, domain, nets string
		var approved bool
		if err := rows.Scan(&kind, &domain, &nets, &approved); err != nil {
			t.Fatal(err)
		}
		if approved {
			got = append(got, kind+" "+domain+nets)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "ip 10.20.0.2/32" {
		t.Fatalf("approved scope after retarget = %q, want only [ip 10.20.0.2/32]", got)
	}
}
