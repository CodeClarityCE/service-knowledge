package js

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-knowledge/src/utilities/tools"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
)

// refusingConnector stands in for a database the caller may not write to.
type refusingConnector struct{}

func (refusingConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, errors.New("permission denied for table package")
}
func (refusingConnector) Driver() driver.Driver { return nil }

func TestAnImportThatCannotWriteReturnsAnError(t *testing.T) {
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"name":"left-pad","dist-tags":{"latest":"1.3.0"},"versions":{"1.3.0":{"name":"left-pad","version":"1.3.0","license":"MIT"}},"time":{"1.3.0":"2018-04-09T01:26:43.000Z"}}`))
	}))
	defer registry.Close()
	t.Setenv("NPM_URL", registry.URL+"/")
	db := bun.NewDB(sql.OpenDB(refusingConnector{}), pgdialect.New())
	defer func() { _ = db.Close() }()

	err := ImportListWithBatching(db, []string{"left-pad"})

	if err == nil {
		t.Fatal("expected an error when no package could be stored")
	}
	for _, want := range []string{"1 of 1", "left-pad", "permission denied for table package"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}

func TestAnEmptyImportSucceeds(t *testing.T) {
	if err := ImportListWithBatching(nil, nil); err != nil {
		t.Fatal(err)
	}
}

// countingRegistry answers each request with the next of the given replies, repeating the last one.
func countingRegistry(t *testing.T, replies ...func(http.ResponseWriter)) (*int, func()) {
	t.Helper()
	retryDelay = time.Millisecond
	var requests int
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := replies[min(requests, len(replies)-1)]
		requests++
		reply(w)
	}))
	t.Setenv("NPM_URL", registry.URL+"/")
	return &requests, func() { registry.Close(); retryDelay = 2 * time.Second }
}

func body(s string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { _, _ = w.Write([]byte(s)) }
}

func status(code int) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(code) }
}

const leftPad = `{"name":"left-pad","dist-tags":{"latest":"1.3.0"},"versions":{"1.3.0":{"name":"left-pad","version":"1.3.0","license":"MIT"}},"time":{"1.3.0":"2018-04-09T01:26:43.000Z"}}`

func TestAnEmptyRegistryDocumentFailsTheImport(t *testing.T) {
	requests, done := countingRegistry(t, body(`{}`))
	defer done()
	db := bun.NewDB(sql.OpenDB(refusingConnector{}), pgdialect.New())
	defer func() { _ = db.Close() }()

	err := ImportListWithBatching(db, []string{"left-pad"})

	if err == nil {
		t.Fatal("expected an error when the registry returned no package")
	}
	for _, want := range []string{"1 of 1", "left-pad", "no package document"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	var unimported *tools.UnimportedPackages
	if !errors.As(err, &unimported) || len(unimported.Failed) != 1 || len(unimported.NotFound) != 0 {
		t.Errorf("an empty document must count as not fetched, got %v", err)
	}
	// The batch and the one-at-a-time retry each try every attempt.
	if *requests != 2*downloadAttempts {
		t.Errorf("registry got %d requests, want %d", *requests, 2*downloadAttempts)
	}
}

func TestDownloadRetriesATransientFailure(t *testing.T) {
	requests, done := countingRegistry(t, status(http.StatusServiceUnavailable), body(`{}`), body(leftPad))
	defer done()

	result, err := download("left-pad")

	if err != nil {
		t.Fatal(err)
	}
	defer budget.Release(result.reserved)
	if result.Name != "left-pad" || *requests != 3 {
		t.Errorf("got %q after %d requests, want left-pad after 3", result.Name, *requests)
	}
}

func TestDownloadDoesNotRetryAMissingPackage(t *testing.T) {
	requests, done := countingRegistry(t, status(http.StatusNotFound))
	defer done()

	if _, err := download("left-pad"); err == nil {
		t.Fatal("expected an error for a missing package")
	}
	if *requests != 1 {
		t.Errorf("registry got %d requests, want 1", *requests)
	}
}

func TestAMissingPackageIsReportedAsNotFound(t *testing.T) {
	_, done := countingRegistry(t, status(http.StatusNotFound))
	defer done()
	db := bun.NewDB(sql.OpenDB(refusingConnector{}), pgdialect.New())
	defer func() { _ = db.Close() }()

	err := ImportListWithBatching(db, []string{"no-such-package"})

	var unimported *tools.UnimportedPackages
	if !errors.As(err, &unimported) {
		t.Fatalf("got %v, want *tools.UnimportedPackages", err)
	}
	if len(unimported.NotFound) != 1 || unimported.NotFound[0] != "no-such-package" || len(unimported.Failed) != 0 {
		t.Errorf("got not found %v and failed %v, want only no-such-package not found", unimported.NotFound, unimported.Failed)
	}
}

func TestAnUnreachableRegistryReportsThePackageAsNotFetched(t *testing.T) {
	_, done := countingRegistry(t, status(http.StatusServiceUnavailable))
	defer done()
	db := bun.NewDB(sql.OpenDB(refusingConnector{}), pgdialect.New())
	defer func() { _ = db.Close() }()

	err := ImportListWithBatching(db, []string{"ms"})

	var unimported *tools.UnimportedPackages
	if !errors.As(err, &unimported) {
		t.Fatalf("got %v, want *tools.UnimportedPackages", err)
	}
	if len(unimported.Failed) != 1 || unimported.Failed[0] != "ms" || len(unimported.NotFound) != 0 {
		t.Errorf("got failed %v and not found %v, want only ms failed", unimported.Failed, unimported.NotFound)
	}
}
