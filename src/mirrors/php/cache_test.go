package php

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-knowledge/src/testhelper"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
	"github.com/uptrace/bun"
)

// fakePackagist serves acme/widget with an old 0.9.0 and a 1.0.0 released at the given time, and counts requests.
func fakePackagist(t *testing.T, released time.Time) *atomic.Int32 {
	t.Helper()
	var requests atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprintf(w, `{"packages":{"acme/widget":[
			{"name":"acme/widget","version":"0.9.0","time":"2019-01-01T00:00:00+00:00","license":["MIT"]},
			{"name":"acme/widget","version":"1.0.0","time":%q,"license":["MIT"]}]}}`, released.UTC().Format(time.RFC3339))
	}))
	previous := packagistURL
	packagistURL = registry.URL + "/"
	t.Cleanup(func() { packagistURL = previous; registry.Close() })
	return &requests
}

func TestPhpUpdatesRefetchByFetchTime(t *testing.T) {
	now := time.Now()
	longAgo := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		fetchedAt time.Time
		refetch   bool
	}{
		{"fetched hours ago", now.Add(-5 * time.Hour), true},
		{"fetched minutes ago", now.Add(-5 * time.Minute), false},
		{"never recorded a fetch", time.Time{}, true},
	}
	paths := map[string]func(db *bun.DB, name string) error{
		"one package": UpdatePackage,
		"batch":       func(db *bun.DB, name string) error { return UpdatePackagesBatch(db, []string{name}) },
	}
	for pathName, update := range paths {
		for _, c := range cases {
			t.Run(pathName+"/"+c.name, func(t *testing.T) {
				requests := fakePackagist(t, now.Add(-5*time.Minute))
				db := testhelper.PackageDB(t)
				seed := knowledge.Package{Name: "acme/widget", Language: "php", LatestVersion: "1.0.0", Time: longAgo, FetchedAt: c.fetchedAt}
				if _, err := db.NewInsert().Model(&seed).Exec(context.Background()); err != nil {
					t.Fatalf("seed: %v", err)
				}

				if err := update(db, "acme/widget"); err != nil {
					t.Fatalf("update: %v", err)
				}

				if got := requests.Load() > 0; got != c.refetch {
					t.Fatalf("downloaded = %v, want %v", got, c.refetch)
				}
				if c.refetch {
					if fetched := testhelper.StoredPackage(t, db, "acme/widget", "php").FetchedAt; time.Since(fetched) > time.Minute {
						t.Errorf("fetched_at = %v after a download, want about now", fetched)
					}
				}
			})
		}
	}
}

func TestPhpPackageTimeIsTheNewestRelease(t *testing.T) {
	released := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	fakePackagist(t, released)
	db := testhelper.PackageDB(t)

	if err := UpdatePackage(db, "acme/widget"); err != nil {
		t.Fatalf("update: %v", err)
	}

	if got := testhelper.StoredPackage(t, db, "acme/widget", "php").Time; !got.Equal(released) {
		t.Errorf("package time = %v, want the 1.0.0 release %v", got, released)
	}
}
