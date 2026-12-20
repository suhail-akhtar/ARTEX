package traffic

import (
	"bytes"
	"path/filepath"
	"testing"
)

// A task archive restores what the live store held for an exchange: the task
// it was recorded for (evidence and coverage checks match on it), its timing
// and wire state, and its WebSocket/SSE messages, which archiving deletes from
// the live store.
func TestArchiveKeepsTaskAndStreamMessages(t *testing.T) {
	const host = "ws.archive.test"
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := src.RecordExternal(ExternalExchange{Method: "GET", URL: "https://" + host + "/socket", Status: 101}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := src.DB().QueryRow(`SELECT id FROM exchanges WHERE host=?`, host).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := src.DB().Exec(`UPDATE exchanges SET task_id='42', duration_ms=1500, incomplete=1, wire_error='reset by peer' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := src.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES (?,1,100,'c2s',1,5,'hello'),(?,2,101,'s2c',1,5,'world')`, id, id); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := src.ExportHosts([]string{host}, dir); err != nil || n != 1 {
		t.Fatalf("ExportHosts = (%d, %v)", n, err)
	}
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if n, err := dst.ImportArchive(dir); err != nil || n != 1 {
		t.Fatalf("ImportArchive = (%d, %v)", n, err)
	}
	var task, wireErr string
	var duration, incomplete int64
	if err := dst.DB().QueryRow(`SELECT task_id, duration_ms, incomplete, wire_error FROM exchanges WHERE id=?`, id).Scan(&task, &duration, &incomplete, &wireErr); err != nil {
		t.Fatal(err)
	}
	if task != "42" || duration != 1500 || incomplete != 1 || wireErr != "reset by peer" {
		t.Fatalf("restored exchange task=%q duration=%d incomplete=%d wire_error=%q", task, duration, incomplete, wireErr)
	}
	rows, err := dst.DB().Query(`SELECT direction, payload FROM stream_messages WHERE exchange_id=? ORDER BY seq`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got [][]byte
	for rows.Next() {
		var dir string
		var payload []byte
		if err := rows.Scan(&dir, &payload); err != nil {
			t.Fatal(err)
		}
		got = append(got, append([]byte(dir+":"), payload...))
	}
	if len(got) != 2 || !bytes.Equal(got[0], []byte("c2s:hello")) || !bytes.Equal(got[1], []byte("s2c:world")) {
		t.Fatalf("restored messages = %q, want c2s:hello and s2c:world", got)
	}
}
