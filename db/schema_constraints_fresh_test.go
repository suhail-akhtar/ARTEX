package db

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A fresh install runs schema.sql before the migrations, so a migration that
// adds a constraint together with an IF NOT EXISTS column or table can be
// skipped there while upgraded installs have it. Open a brand-new database and
// check every constraint a migration names exists, unless one drops it again.
func TestFreshInstallHasEveryMigrationConstraint(t *testing.T) {
	dsn := testDSN(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Skipf("test DSN is not a URL: %v", err)
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	if err := admin.Ping(); err != nil {
		SkipPGUnavailable(t, err)
	}
	name := fmt.Sprintf("artex_fresh_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE DATABASE ` + name); err != nil {
		t.Skipf("cannot create a scratch database: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
	u.Path = "/" + name
	fresh, err := Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close() })

	named := regexp.MustCompile(`(?i)\bCONSTRAINT\s+"?(\w+)"?\s+(?:CHECK|UNIQUE|FOREIGN|PRIMARY|REFERENCES|EXCLUDE)\b`)
	dropped := regexp.MustCompile(`(?i)DROP CONSTRAINT\s+(?:IF EXISTS\s+)?"?(\w+)"?`)
	files, err := filepath.Glob("migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	drops := map[string]bool{}
	for _, f := range append(files, "schema.sql") {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(f, "migrations") {
			for _, m := range named.FindAllStringSubmatch(string(src), -1) {
				want[m[1]] = filepath.Base(f)
			}
		}
		for _, m := range dropped.FindAllStringSubmatch(string(src), -1) {
			drops[m[1]] = true
		}
	}
	if len(want) == 0 {
		t.Fatal("no named constraints found in migrations")
	}
	for c, file := range want {
		var ok bool
		if err := fresh.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname=$1)`, c).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		// A constraint some file drops may be re-added under the same name; only
		// one nobody drops must exist.
		if !ok && !drops[c] {
			t.Errorf("constraint %s from %s is missing on a fresh install", c, file)
		}
	}
}
