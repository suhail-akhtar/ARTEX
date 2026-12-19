package db

import (
	"encoding/json"
	"testing"
)

// An archive written before a NOT NULL column existed has no key for it. The
// restore must give that column its schema default rather than NULL.
func TestRestoreArchiveRowsFillsColumnsTheArchivePredates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("archive defaults", "restore an older archive", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, "xss", "archived finding", "low", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Export both rows the way an archive does, drop the keys of columns added
	// later, delete the originals and restore from the stripped rows.
	export := func(table string, id int64, drop ...string) json.RawMessage {
		t.Helper()
		var raw []byte
		if err := d.QueryRow(`SELECT json_agg(t) FROM `+table+` t WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			for _, k := range drop {
				delete(row, k)
			}
		}
		out, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	findingRows := export("findings", findingID, "poe_level", "verification_status", "verification_note")
	nodeRows := export("exploration_nodes", nodeID, "content_version")
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, findingID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, nodeID); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := insertArchiveRows(tx, "exploration_nodes", nodeRows); err != nil {
		t.Fatalf("restore exploration_nodes from an older archive: %v", err)
	}
	if err := insertArchiveRows(tx, "findings", findingRows); err != nil {
		t.Fatalf("restore findings from an older archive: %v", err)
	}
	var contentVersion, poeLevel int
	var status, note string
	if err := tx.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&contentVersion); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SELECT poe_level, verification_status, verification_note FROM findings WHERE id=$1`, findingID).Scan(&poeLevel, &status, &note); err != nil {
		t.Fatal(err)
	}
	if contentVersion != 0 || poeLevel != 0 || status != "unverified" || note != "" {
		t.Fatalf("restored defaults: content_version=%d poe_level=%d verification_status=%q verification_note=%q",
			contentVersion, poeLevel, status, note)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
