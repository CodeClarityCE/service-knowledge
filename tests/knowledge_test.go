package knowledge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CodeClarityCE/service-knowledge/src/mirrors/js"
	"github.com/CodeClarityCE/service-knowledge/src/testhelper"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
)

// TestUpdate fetches a real package from the npm registry and stores it with its versions.
func TestUpdate(t *testing.T) {
	t.Setenv("NPM_URL", "https://registry.npmjs.org/")
	db := testhelper.PackageDB(t)

	if err := js.UpdatePackage(db, "@types/body-parser"); err != nil {
		t.Fatalf("update package: %v", err)
	}

	var pack knowledge.Package
	err := db.NewSelect().Model(&pack).Relation("Versions").
		Where("p.name = ? AND p.language = ?", "@types/body-parser", "javascript").
		Scan(context.Background())
	if err != nil {
		t.Fatalf("read package: %v", err)
	}
	if pack.LatestVersion == "" || len(pack.Versions) == 0 {
		t.Fatalf("package stored without versions: latest %q, %d versions", pack.LatestVersion, len(pack.Versions))
	}
}

// TestABatchStoresWhatItCanAndReportsTheRest serves one package and refuses another.
func TestABatchStoresWhatItCanAndReportsTheRest(t *testing.T) {
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/left-pad" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"name":"left-pad","license":"MIT","dist-tags":{"latest":"1.3.0"},"versions":{"1.3.0":{"name":"left-pad","version":"1.3.0","license":"MIT"}},"time":{"1.3.0":"2018-04-09T01:26:43.000Z"}}`))
	}))
	defer registry.Close()
	t.Setenv("NPM_URL", registry.URL+"/")
	db := testhelper.PackageDB(t)

	err := js.ImportListWithBatching(db, []string{"left-pad", "no-such-package"})

	if err == nil || !strings.Contains(err.Error(), "1 of 2") || !strings.Contains(err.Error(), "no-such-package") {
		t.Fatalf("expected an error naming the missing package, got %v", err)
	}
	var license string
	err = db.NewSelect().Model((*knowledge.Package)(nil)).Column("license").
		Where("name = ? AND language = ?", "left-pad", "javascript").Scan(context.Background(), &license)
	if err != nil || license != "MIT" {
		t.Fatalf("left-pad not stored with its license: %q, %v", license, err)
	}
}
