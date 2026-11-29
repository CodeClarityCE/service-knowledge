package testhelper

import (
	"context"
	"testing"

	"github.com/CodeClarityCE/utility-boilerplates/testdeps"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
	"github.com/uptrace/bun"
)

// PackageDB returns an empty database with the package and version tables, keyed as the upserts expect.
func PackageDB(t *testing.T) *bun.DB {
	t.Helper()
	db := testdeps.Postgres(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`); err != nil {
		t.Fatalf("create extension: %v", err)
	}
	for _, model := range []any{(*knowledge.Package)(nil), (*knowledge.Version)(nil)} {
		if _, err := db.NewCreateTable().Model(model).Exec(ctx); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	for _, index := range []string{
		`CREATE UNIQUE INDEX ON package (name, language)`,
		`CREATE UNIQUE INDEX ON version (package_id, version)`,
	} {
		if _, err := db.ExecContext(ctx, index); err != nil {
			t.Fatalf("create index: %v", err)
		}
	}
	return db
}

// StoredPackage reads the row of one package.
func StoredPackage(t *testing.T, db *bun.DB, name, language string) knowledge.Package {
	t.Helper()
	var pack knowledge.Package
	err := db.NewSelect().Model(&pack).Where("name = ? AND language = ?", name, language).Scan(context.Background())
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return pack
}
