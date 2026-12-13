package js

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-knowledge/src/testhelper"
	"github.com/CodeClarityCE/service-knowledge/src/utilities/tools"
	"github.com/CodeClarityCE/service-knowledge/src/utilities/types"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
)

// sizedDocument is a valid registry document of at least size bytes.
func sizedDocument(name string, size int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"name":%q,"versions":{"1.0.0":{"version":"1.0.0","license":"MIT","dependencies":{"a":"^1.0.0"}}},"ignored":[0`, name)
	for b.Len() < size {
		b.WriteString(`,"some text the importer does not store"`)
	}
	b.WriteString(`]}`)
	return b.String()
}

// cutOff announces more bytes than it sends, so the client sees the body end early.
func cutOff(s string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", fmt.Sprint(len(s)))
		_, _ = w.Write([]byte(s[:len(s)/2]))
	}
}

// requireFreeBudget fails unless nothing is reserved any more.
func requireFreeBudget(t *testing.T) {
	t.Helper()
	if !budget.TryAcquire(documentBudget) {
		t.Fatal("part of the budget is still reserved")
	}
	budget.Release(documentBudget)
}

// within fails the test when run does not return in time, which is how a deadlock shows.
func within(t *testing.T, limit time.Duration, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("still running after %v", limit)
	}
}

func TestADownloadReservesByDocumentSize(t *testing.T) {
	for _, c := range []struct {
		size     int
		reserved int64
	}{
		{100 << 10, firstReservation},
		{2 << 20, firstReservation * reservationGrowth},
		{5 << 20, documentBudget},
		{int(documentBudget) + 1<<20, documentBudget},
	} {
		t.Run(fmt.Sprint(c.size), func(t *testing.T) {
			_, done := countingRegistry(t, body(sizedDocument("big", c.size)))
			defer done()

			doc, err := download("big")

			if err != nil {
				t.Fatal(err)
			}
			if doc.Name != "big" || doc.reserved != c.reserved {
				t.Errorf("got %q reserving %d, want big reserving %d", doc.Name, doc.reserved, c.reserved)
			}
			if rest := documentBudget - doc.reserved; !budget.TryAcquire(rest) {
				t.Error("more than the reservation is held")
			} else if budget.TryAcquire(1) {
				t.Error("less than the reservation is held")
			} else {
				budget.Release(rest)
			}
			budget.Release(doc.reserved)
			requireFreeBudget(t)
		})
	}
}

func TestAFailedDownloadGivesItsReservationBack(t *testing.T) {
	large := sizedDocument("big", 2<<20)
	for name, reply := range map[string]func(http.ResponseWriter){
		"missing":          status(http.StatusNotFound),
		"unavailable":      status(http.StatusServiceUnavailable),
		"rate limited":     status(http.StatusTooManyRequests),
		"empty":            body(`{}`),
		"cut off":          cutOff(large),
		"trailing garbage": body(leftPad + `garbage`),
	} {
		t.Run(name, func(t *testing.T) {
			rateLimitDelay = time.Millisecond
			defer func() { rateLimitDelay = 30 * time.Second }()
			_, done := countingRegistry(t, reply)
			defer done()

			if _, err := download("big"); err == nil {
				t.Fatal("expected an error")
			}
			requireFreeBudget(t)
		})
	}
}

func TestDownloadRetriesACutOffLargeDocument(t *testing.T) {
	large := sizedDocument("big", 2<<20)
	// The first reply outgrows the first reservation, the second is cut off, the third is whole.
	requests, done := countingRegistry(t, body(large), cutOff(large), body(large))
	defer done()

	doc, err := download("big")

	if err != nil {
		t.Fatal(err)
	}
	budget.Release(doc.reserved)
	if doc.Name != "big" || *requests != 3 {
		t.Errorf("got %q after %d requests, want big after 3", doc.Name, *requests)
	}
}

func TestRateLimitsAreCountedAgainForALargerReservation(t *testing.T) {
	rateLimitDelay = time.Millisecond
	defer func() { rateLimitDelay = 30 * time.Second }()
	limited, large := status(http.StatusTooManyRequests), body(sizedDocument("big", 2<<20))
	requests, done := countingRegistry(t, limited, limited, limited, large, limited, large)
	defer done()

	doc, err := download("big")

	if err != nil {
		t.Fatal(err)
	}
	budget.Release(doc.reserved)
	if doc.Name != "big" || *requests != 6 {
		t.Errorf("got %q after %d requests, want big after 6", doc.Name, *requests)
	}
}

func TestARateLimitedDownloadHoldsNothingWhileItWaits(t *testing.T) {
	rateLimitDelay = 200 * time.Millisecond
	defer func() { rateLimitDelay = 30 * time.Second }()
	var requests atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(leftPad))
	}))
	defer registry.Close()
	t.Setenv("NPM_URL", registry.URL+"/")
	failed := make(chan error, 1)
	go func() {
		doc, err := download("left-pad")
		budget.Release(doc.reserved)
		failed <- err
	}()

	within(t, 10*time.Second, func() {
		for requests.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		_ = budget.Acquire(context.Background(), documentBudget)
	})
	if got := requests.Load(); got != 1 {
		t.Errorf("the budget came free after %d requests, want during the first wait", got)
	}
	budget.Release(documentBudget)
	if err := <-failed; err != nil {
		t.Fatal(err)
	}
}

// sizedRegistry serves each name a document of the given size.
func sizedRegistry(t *testing.T, sizes map[string]int) {
	t.Helper()
	documents := map[string]string{}
	for name, size := range sizes {
		documents[name] = sizedDocument(name, size)
	}
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(documents[strings.Trim(r.URL.Path, "/")]))
	}))
	t.Cleanup(registry.Close)
	t.Setenv("NPM_URL", registry.URL+"/")
}

func mixedSizes() (map[string]int, []string) {
	sizes := map[string]int{"huge-0": int(documentBudget) + 1<<20, "huge-1": int(documentBudget) + 1<<20}
	for i := range 6 {
		sizes[fmt.Sprintf("large-%d", i)] = 5 << 20
		sizes[fmt.Sprintf("medium-%d", i)] = 1 << 20
		sizes[fmt.Sprintf("small-%d", i)] = 1 << 10
	}
	var names []string
	for name := range sizes {
		names = append(names, name)
	}
	return sizes, names
}

func TestABatchThatCannotStoreLargePackagesDoesNotBlock(t *testing.T) {
	sizes, names := mixedSizes()
	sizedRegistry(t, sizes)
	db := bun.NewDB(sql.OpenDB(refusingConnector{}), pgdialect.New())
	defer func() { _ = db.Close() }()

	var err error
	within(t, time.Minute, func() { err = ImportListWithBatching(db, names) })

	var unimported *tools.UnimportedPackages
	if !errors.As(err, &unimported) || len(unimported.Failed) != len(names) {
		t.Fatalf("got %v, want all %d packages failed", err, len(names))
	}
	requireFreeBudget(t)
}

func TestABatchStoresPackagesOfEverySize(t *testing.T) {
	sizes, names := mixedSizes()
	sizedRegistry(t, sizes)
	db := testhelper.PackageDB(t)

	var err error
	within(t, time.Minute, func() { err = ImportListWithBatching(db, names) })

	if err != nil {
		t.Fatal(err)
	}
	for _, model := range []any{(*knowledge.Package)(nil), (*knowledge.Version)(nil)} {
		if got, err := db.NewSelect().Model(model).Count(context.Background()); err != nil || got != len(names) {
			t.Errorf("%T: stored %d rows (%v), want %d", model, got, err, len(names))
		}
	}
	requireFreeBudget(t)
}

func TestPackagesAreStoredBeforeTheBatchEnds(t *testing.T) {
	db := testhelper.PackageDB(t)
	documents := map[string]string{"small": leftPad, "large": sizedDocument("large", 1<<20), "last": sizedDocument("last", 1<<10)}
	var early atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Trim(r.URL.Path, "/")
		// The last package is served only once the other two are stored, or after a while.
		for deadline := time.Now().Add(10 * time.Second); name == "last" && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if stored, err := db.NewSelect().Model((*knowledge.Package)(nil)).Count(r.Context()); err == nil && stored == 2 {
				early.Store(2)
				break
			}
		}
		_, _ = w.Write([]byte(documents[name]))
	}))
	defer registry.Close()
	t.Setenv("NPM_URL", registry.URL+"/")

	if err := UpdatePackagesBatch(db, []string{"small", "large", "last"}); err != nil {
		t.Fatal(err)
	}
	if early.Load() != 2 {
		t.Error("the downloaded packages were kept until the batch ended")
	}
}

func TestBatchesShareOneConnectionWithoutBlocking(t *testing.T) {
	sizes, names := mixedSizes()
	for i := range 230 {
		name := fmt.Sprintf("tiny-%d", i)
		sizes[name] = 1 << 10
		names = append(names, name)
	}
	sizedRegistry(t, sizes)
	db := testhelper.PackageDB(t)
	db.SetMaxOpenConns(1)

	var err error
	within(t, time.Minute, func() { err = ImportListWithBatching(db, names) })

	if err != nil {
		t.Fatal(err)
	}
	requireFreeBudget(t)
}

func TestAPackageThatCannotBeStoredIsReported(t *testing.T) {
	sizedRegistry(t, map[string]int{"good": 1 << 10, "bad": 1 << 10, "bad-large": 1 << 20})
	db := testhelper.PackageDB(t)
	if _, err := db.ExecContext(context.Background(), `ALTER TABLE package ADD CONSTRAINT refused CHECK (name NOT LIKE 'bad%')`); err != nil {
		t.Fatal(err)
	}

	err := ImportListWithBatching(db, []string{"good", "bad", "bad-large"})

	var unimported *tools.UnimportedPackages
	if !errors.As(err, &unimported) {
		t.Fatalf("got %v, want *tools.UnimportedPackages", err)
	}
	sort.Strings(unimported.Failed)
	if !reflect.DeepEqual(unimported.Failed, []string{"bad", "bad-large"}) || len(unimported.NotFound) != 0 {
		t.Errorf("got failed %v and not found %v, want bad and bad-large failed", unimported.Failed, unimported.NotFound)
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Errorf("error %q does not say why", err)
	}
	testhelper.StoredPackage(t, db, "good", "javascript")
}

func TestDecodingDoesNotBufferTheDocument(t *testing.T) {
	document := strings.NewReader(sizedDocument("big", 20<<20))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	if _, err := decodeDocument(document); err != nil {
		t.Fatal(err)
	}

	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 2<<20 {
		t.Errorf("decoding a 20 MB document allocated %d bytes, want under 2 MB", allocated)
	}
}

// oddDocument has the shapes real registry documents mix: repeated and null members, other letter cases,
// invalid UTF-8, licences and authors as strings or objects, and previews.
const oddDocument = `{
	"Name":"odd","description":"bad \xff byte \ud800","homepage":null,"_rev":"1-a","unknown":{"deep":[1,{"a":null}]},
	"dist-tags":{"latest":"2.0.0","next":"3.0.0-rc.1"},"author":"Jane","license":{"type":"MIT","url":"u"},
	"maintainers":[{"name":"jane","email":"j@example.com"}],"repository":{"type":"git","url":"git+https://example.com/a.git"},
	"versions":{
		"1.0.0":{"version":"1.0.0","licenses":[{"type":"MIT"},{"type":"Apache-2.0"}],"dependencies":{"a":"^1","b":null,"a":"^2"},"scripts":{"test":"x","install":" "}},
		"2.0.0":{"version":"2.0.0","license":"MIT","dependencies":{},"devDependencies":{"a":"^2","c":"~3"},"scripts":{"build":"y","postinstall":"node i.js"},
			"gitHead":"2fca6157","engines":{"node":">=18"},"dist":{"shasum":"s","tarball":"t","integrity":"i","signatures":[{"keyid":"k","sig":"g"}]},
			"peerDependencies":{"r":"1"},"peerDependenciesMeta":{"r":{"optional":true}},"bundleDependencies":false,"bundledDependencies":["x"],
			"optionalDependencies":{"o":"1"},"deprecated":"use 3","size":1e3},
		"3.0.0-rc.1":{"version":"3.0.0-rc.1","dependencies":null,"scripts":null,"license":["MIT"]},
		"4.0.0":null,
		"1.0.0":{"version":"1.0.0","dependencies":{"d":"4"}}
	},
	"time":{"created":"2018-04-09T01:26:43.000Z","1.0.0":"2018-04-09T01:26:43.000Z","2.0.0":"2019-04-09T01:26:43.000Z"}
}
`

// storedFields is the package the importer would store, without the fetch time and in version order.
func storedFields(doc types.Npm) knowledge.Package {
	pack := tools.CreatePackageInfoNpm(doc)
	pack.FetchedAt = time.Time{}
	sort.Slice(pack.Versions, func(i, j int) bool { return pack.Versions[i].Version < pack.Versions[j].Version })
	return pack
}

func TestDecodingMatchesUnmarshal(t *testing.T) {
	odd := strings.ReplaceAll(oddDocument, `\xff`, "\xff")
	for name, document := range map[string]string{
		"odd":                      odd,
		"plain":                    leftPad,
		"large":                    sizedDocument("big", 1<<20),
		"null":                     `null`,
		"trailing space":           leftPad + " \n",
		"trailing garbage":         leftPad + `x`,
		"second document":          leftPad + leftPad,
		"cut off":                  odd[:len(odd)/2],
		"nothing":                  ``,
		"array":                    `[]`,
		"a number as dependency":   `{"name":"a","versions":{"1.0.0":{"dependencies":{"b":1}}}}`,
		"a string as version":      `{"name":"a","versions":{"1.0.0":"1.0.0"}}`,
		"a string as dependencies": `{"name":"a","versions":{"1.0.0":{"dependencies":"b"}}}`,
		"a bad time":               `{"name":"a","time":{"1.0.0":"yesterday"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var want types.Npm
			wantErr := json.Unmarshal([]byte(document), &want)

			got, err := decodeDocument(bytes.NewReader([]byte(document)))

			if (err == nil) != (wantErr == nil) {
				t.Fatalf("got error %v, json.Unmarshal gives %v", err, wantErr)
			}
			if err == nil && !reflect.DeepEqual(storedFields(got), storedFields(want)) {
				t.Errorf("got  %+v\nwant %+v", storedFields(got), storedFields(want))
			}
		})
	}
}

func TestSharedStringsAreBounded(t *testing.T) {
	dependencies := map[string]string{}
	for i := range maxSharedStrings {
		dependencies[fmt.Sprintf("d%d", i)] = fmt.Sprintf("^1.%d.0", i)
	}
	seen := map[string]string{}

	shared := shareStrings(dependencies, seen)

	if !reflect.DeepEqual(shared, dependencies) {
		t.Error("the copy differs from the dependencies")
	}
	if len(seen) > maxSharedStrings {
		t.Errorf("the table holds %d strings, want at most %d", len(seen), maxSharedStrings)
	}
}
