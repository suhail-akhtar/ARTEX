package traffic

import (
	"bytes"
	"testing"
	"time"
)

func rawCounts(t *testing.T, tr *Traffic) (tcp, udp, refs int) {
	t.Helper()
	if err := tr.db.QueryRow(`SELECT (SELECT count(*) FROM raw_tcp_streams), (SELECT count(*) FROM raw_udp_datagrams),
		(SELECT count(*) FROM blob_refs WHERE exchange_id IN (SELECT id FROM raw_tcp_streams UNION SELECT id FROM raw_udp_datagrams)
		 OR exchange_id NOT IN (SELECT id FROM exchanges))`).Scan(&tcp, &udp, &refs); err != nil {
		t.Fatal(err)
	}
	return
}

func recordRaw(t *testing.T, tr *Traffic, host string, at time.Time) {
	t.Helper()
	big := bytes.Repeat([]byte("secret-payload "), 4096) // spills to a blob
	if _, err := tr.RecordRawTCPStream(RawTCPCapture{Host: host, Port: 22, StartedAt: at, EndedAt: at.Add(time.Second),
		C2SBytes: int64(len(big)), C2SData: big}, 64); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordRawUDPDatagram(RawUDPCapture{AssociationID: "a1", Host: host, Port: 53, Direction: "c2s",
		Timestamp: at, Payload: big}, 64); err != nil {
		t.Fatal(err)
	}
}

// Clearing traffic, the retention sweep and deleting a host take the raw TCP
// and UDP captures (and their blob references) with the exchanges.
func TestRawCapturesAreDeletedWithTraffic(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	now := time.Now()

	recordRaw(t, tr, "raw.example", now)
	if tcp, udp, refs := rawCounts(t, tr); tcp != 1 || udp != 1 || refs == 0 {
		t.Fatalf("after recording: tcp=%d udp=%d refs=%d, want 1 1 and spilled blobs", tcp, udp, refs)
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if tcp, udp, refs := rawCounts(t, tr); tcp != 0 || udp != 0 || refs != 0 {
		t.Fatalf("after DeleteAll: tcp=%d udp=%d refs=%d, want nothing left", tcp, udp, refs)
	}

	recordRaw(t, tr, "old.example", now.Add(-48*time.Hour))
	recordRaw(t, tr, "new.example", now)
	if _, err := tr.DeleteOlderThan(now.Add(-24 * time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if tcp, udp, _ := rawCounts(t, tr); tcp != 1 || udp != 1 {
		t.Fatalf("after retention: tcp=%d udp=%d, want only the recent capture", tcp, udp)
	}

	if _, err := tr.DeleteHost("new.example"); err != nil {
		t.Fatal(err)
	}
	if tcp, udp, refs := rawCounts(t, tr); tcp != 0 || udp != 0 || refs != 0 {
		t.Fatalf("after DeleteHost: tcp=%d udp=%d refs=%d, want nothing left", tcp, udp, refs)
	}
}
