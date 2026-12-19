package db

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// An archive written before columns were added has no keys for them. Simulate
// that across every restored table, the streamed LLM records and the task and
// exploration stubs by dropping each column schema.sql adds later, and check
// the restore still succeeds and fills those columns in.
func TestRestoreArchiveThatPredatesDefaultedColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("archive old format", "restore an old archive", TaskCreateOptions{Name: "old archive"})
	if err != nil {
		t.Fatal(err)
	}
	var assetID int64
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID))
		_, _ = d.DeleteFindingsByTask(task.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		if assetID != 0 {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		}
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err = d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("old-archive-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []int64{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, "xss", "old archive finding", SeverityLow, "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO task_scope(task_id,kind,value) VALUES ($1,'keyword','old-archive')`,
		`INSERT INTO intercept_pending(task_id,tool_name) VALUES ($1::bigint::text,'Bash')`,
		`INSERT INTO task_dreamer_state(task_id,enabled,passes_today,input_tokens,output_tokens,cursor_id) VALUES ($1,true,1,2,3,4)`,
		`INSERT INTO task_dreamer_activity(task_id,activity_id) VALUES ($1,5)`,
		`INSERT INTO task_dreamer_batches(task_id,input_hash,payload,record_ids) VALUES ($1,repeat('b',64),'{}',ARRAY[6]::bigint[])`,
	} {
		if _, err := d.Exec(q, task.ID); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := d.InsertLLMRecord(&LLMRecord{TaskID: fmt.Sprint(task.ID), Model: "old-model", SessionID: "old-session", Status: "ok"}); err != nil {
		t.Fatal(err)
	}

	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := d.ClaimTaskArchiveJob(t.Context()); err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("archive claim = %+v, %v", claimed, err)
	}
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/old-archive.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}

	// Turn the snapshot into one from before every defaulted column existed.
	dropped := map[string][]string{}
	for table, raw := range snapshot.Tables {
		cols := defaultedColumns(t, d, table)
		if len(cols) == 0 || rawRowCount(raw) == 0 {
			continue
		}
		snapshot.Tables[table] = dropArchiveKeys(t, raw, cols)
		dropped[table] = cols
	}
	var oldRecords bytes.Buffer
	llmCols := defaultedColumns(t, d, "llm_records")
	sc := bufio.NewScanner(&llmRecords)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		oldRecords.Write(dropArchiveKeys(t, line, llmCols))
		oldRecords.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tasks", "explorations", "exploration_nodes", "findings", "assets", "task_scope", "intercept_pending"} {
		if len(dropped[want]) == 0 {
			t.Fatalf("no defaulted columns dropped from %s; dropped=%v", want, dropped)
		}
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if claimed, err := d.ClaimTaskArchiveJob(t.Context()); err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snapshot, 0, &oldRecords); err != nil {
		t.Fatalf("restore an archive that predates defaulted columns: %v", err)
	}

	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	var verification string
	if err := d.QueryRow(`SELECT verification_status FROM findings WHERE id=$1`, findingID).Scan(&verification); err != nil {
		t.Fatal(err)
	}
	if verification != "unverified" {
		t.Fatalf("restored finding verification_status=%q, want the default", verification)
	}
	var approved bool
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1`, task.ID).Scan(&approved); err != nil {
		t.Fatal(err)
	}
	var decisionSource string
	if err := d.QueryRow(`SELECT decision_source FROM intercept_pending WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&decisionSource); err != nil {
		t.Fatal(err)
	}
	var records int
	if err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&records); err != nil {
		t.Fatal(err)
	}
	var dreamer int
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_state WHERE task_id=$1 AND lease_token=''`, task.ID).Scan(&dreamer); err != nil {
		t.Fatal(err)
	}
	if approved || decisionSource != "unknown" || records != 1 || dreamer != 1 {
		t.Fatalf("restored rows: approved_by_operator=%v decision_source=%q llm_records=%d dreamer_state=%d", approved, decisionSource, records, dreamer)
	}
}

// defaultedColumns lists table's columns that schema.sql or a migration adds to
// an existing table (ALTER TABLE ... ADD COLUMN) and that have a default now:
// the columns an archive from before those changes lacks, and that a restore
// can fill in.
func defaultedColumns(t *testing.T, d *DB, table string) []string {
	t.Helper()
	files, err := filepath.Glob("migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	added := map[string]bool{}
	re := regexp.MustCompile(`(?im)^\s*ALTER TABLE\s+(?:IF EXISTS\s+)?(\w+)\s+ADD COLUMN\s+IF NOT EXISTS\s+(\w+)\b`)
	for _, f := range append([]string{"schema.sql"}, files...) {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			if strings.EqualFold(m[1], table) {
				added[strings.ToLower(m[2])] = true
			}
		}
	}
	rows, err := d.Query(`SELECT column_name FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name=$1 AND column_default IS NOT NULL
ORDER BY ordinal_position`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		if added[c] {
			cols = append(cols, c)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return cols
}

// dropArchiveKeys removes keys from a JSON array of rows or a single row.
func dropArchiveKeys(t *testing.T, raw json.RawMessage, keys []string) json.RawMessage {
	t.Helper()
	strip := func(row map[string]json.RawMessage) {
		for _, k := range keys {
			delete(row, k)
		}
	}
	var out []byte
	var err error
	if trimmed := bytes.TrimSpace(raw); strings.HasPrefix(string(trimmed), "{") {
		var row map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &row); err != nil {
			t.Fatal(err)
		}
		strip(row)
		out, err = json.Marshal(row)
	} else {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			strip(row)
		}
		out, err = json.Marshal(rows)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}
