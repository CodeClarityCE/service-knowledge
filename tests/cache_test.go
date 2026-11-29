package knowledge

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-knowledge/src/mirrors/js"
	"github.com/CodeClarityCE/service-knowledge/src/testhelper"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
	"github.com/uptrace/bun"
)

// cacheCase is one stored row and whether an update should download the package again.
type cacheCase struct {
	name      string
	released  time.Time
	fetchedAt time.Time
	refetch   bool
}

func cacheCases() []cacheCase {
	now := time.Now()
	return []cacheCase{
		{"released minutes ago, fetched hours ago", now.Add(-5 * time.Minute), now.Add(-5 * time.Hour), true},
		{"released years ago, fetched minutes ago", time.Date(2018, 4, 9, 1, 26, 43, 0, time.UTC), now.Add(-5 * time.Minute), false},
		{"never recorded a fetch", time.Date(2018, 4, 9, 1, 26, 43, 0, time.UTC), time.Time{}, true},
	}
}

func TestNpmUpdatesRefetchByFetchTimeNotReleaseTime(t *testing.T) {
	paths := map[string]func(db *bun.DB, name string) error{
		"one package": js.UpdatePackage,
		"batch":       func(db *bun.DB, name string) error { return js.UpdatePackagesBatch(db, []string{name}) },
	}
	for pathName, update := range paths {
		for _, c := range cacheCases() {
			t.Run(pathName+"/"+c.name, func(t *testing.T) {
				var requests atomic.Int32
				registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					_, _ = fmt.Fprintf(w, `{"name":"left-pad","dist-tags":{"latest":"1.3.0"},"versions":{"1.3.0":{"name":"left-pad","version":"1.3.0","license":"MIT"}},"time":{"1.3.0":%q}}`,
						c.released.UTC().Format(time.RFC3339))
				}))
				defer registry.Close()
				t.Setenv("NPM_URL", registry.URL+"/")
				db := testhelper.PackageDB(t)
				seed := knowledge.Package{Name: "left-pad", Language: "javascript", LatestVersion: "1.3.0", Time: c.released, FetchedAt: c.fetchedAt}
				if _, err := db.NewInsert().Model(&seed).Exec(context.Background()); err != nil {
					t.Fatalf("seed: %v", err)
				}

				if err := update(db, "left-pad"); err != nil {
					t.Fatalf("update: %v", err)
				}

				if got := requests.Load() > 0; got != c.refetch {
					t.Fatalf("downloaded = %v, want %v", got, c.refetch)
				}
				if c.refetch {
					if fetched := testhelper.StoredPackage(t, db, "left-pad", "javascript").FetchedAt; time.Since(fetched) > time.Minute {
						t.Errorf("fetched_at = %v after a download, want about now", fetched)
					}
				}
			})
		}
	}
}
