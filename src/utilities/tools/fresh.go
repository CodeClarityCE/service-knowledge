package tools

import (
	"time"

	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
)

// RefetchAfter is how long a downloaded package stays fresh before an update downloads it again.
const RefetchAfter = 4 * time.Hour

// FetchedRecently reports whether the package was downloaded within RefetchAfter; a row with no fetch time is stale.
func FetchedRecently(pack knowledge.Package) bool {
	return !pack.FetchedAt.IsZero() && time.Since(pack.FetchedAt) < RefetchAfter
}
