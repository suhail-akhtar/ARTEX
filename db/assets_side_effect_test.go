package db

import "testing"

// A side-effect write that fails at the SQL level (here a forced error on the
// root-domain insert) must not abort the transaction it shares with the asset
// write that triggered it. Without the savepoint, PostgreSQL rejects every
// later statement in the transaction and the subdomain itself is lost.
func TestAssetSideEffectFailureKeepsMainWrite(t *testing.T) {
	d, assets, _ := testSetup(t)
	// Cleanups run last-in first-out: closing is registered first so the
	// trigger cleanup below still has an open database.
	t.Cleanup(func() { _ = d.Close() })

	const root = "side-effect-savepoint.example"
	const sub = "www." + root
	if _, err := d.Exec(`DROP TRIGGER IF EXISTS artex_test_fail_root_side_effect ON assets`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION artex_test_fail_root_side_effect() RETURNS trigger AS $$
BEGIN
	IF NEW.type = 'root_domain' AND NEW.domain = '` + root + `' THEN
		RAISE EXCEPTION 'forced side-effect failure';
	END IF;
	RETURN NEW;
END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TRIGGER artex_test_fail_root_side_effect BEFORE INSERT ON assets
FOR EACH ROW EXECUTE FUNCTION artex_test_fail_root_side_effect()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS artex_test_fail_root_side_effect ON assets`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS artex_test_fail_root_side_effect()`)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ($1, $2)`, root, sub)
	})

	id, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: sub})
	if err != nil {
		t.Fatalf("subdomain write failed because its root-domain side effect failed: %v", err)
	}
	if id == 0 {
		t.Fatal("subdomain write returned id 0")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='subdomain' AND domain=$1`, sub).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("subdomain rows = %d, want 1", n)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='root_domain' AND domain=$1`, root).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("root_domain rows = %d, want 0: the failed side effect must be rolled back", n)
	}
}
