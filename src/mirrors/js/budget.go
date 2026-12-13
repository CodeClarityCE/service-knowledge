package js

import (
	"errors"
	"io"
	"math"

	"golang.org/x/sync/semaphore"
)

const (
	// documentBudget is how many bytes of registry documents the process decodes at once.
	documentBudget int64 = 32 << 20
	// firstReservation is what a download reserves before it knows the document's size.
	firstReservation int64 = 512 << 10
	// reservationGrowth multiplies the reservation of a document that did not fit.
	reservationGrowth = 8
)

// budget is shared by every download in the process. Waiters are served in order, so a large document is not starved.
// A download waits for it only while holding none of it and no open connection, so waiters cannot block each other.
var budget = semaphore.NewWeighted(documentBudget)

// errOutgrown marks a document larger than its reservation.
var errOutgrown = errors.New("document is larger than its reservation")

// largerReservation is the reservation to try next: at most the whole budget.
func largerReservation(reserved int64) int64 {
	return min(reserved*reservationGrowth, documentBudget)
}

// reservedReader fails with errOutgrown once it has read more bytes than were reserved.
type reservedReader struct {
	reader   io.Reader
	left     int64
	outgrown bool
}

// newReservedReader limits reader to the reservation. The whole budget has no limit: the document is alone.
func newReservedReader(reader io.Reader, reserved int64) *reservedReader {
	if reserved >= documentBudget {
		reserved = math.MaxInt64
	}
	return &reservedReader{reader: reader, left: reserved}
}

func (r *reservedReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.left -= int64(n)
	if r.left < 0 {
		r.outgrown = true
		return 0, errOutgrown
	}
	return n, err
}
