package js

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/CodeClarityCE/service-knowledge/src/utilities/tools"
	"github.com/CodeClarityCE/service-knowledge/src/utilities/types"
)

// Shared HTTP client with connection pooling and timeout
var httpClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	},
}

type NpmChanges struct {
	Last_seq string      `json:"last_seq"`
	Results  []NpmResult `json:"results"`
}

type NpmResult struct {
	Changes []struct {
		Rev string `json:"rev"`
	} `json:"changes"`
	ID      string `json:"id"`
	Seq     string `json:"seq"`
	Deleted bool   `json:"deleted"`
}

// downloadAttempts is how many times download asks for a package before giving up.
const downloadAttempts = 3

// retryDelay is the wait before the first retry; it doubles for each later one.
var retryDelay = 2 * time.Second

// retryableError marks a failure that a later request may not hit.
type retryableError struct{ err error }

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

// maxRateLimits is how many times one attempt waits out a 429 before giving up.
const maxRateLimits = 3

// rateLimitDelay is the wait after the first 429; each later one adds as much again.
var rateLimitDelay = 30 * time.Second

// errRateLimited marks a 429 answer.
var errRateLimited = errors.New("rate limited")

// document is a decoded registry document and the part of the budget it holds.
type document struct {
	types.Npm
	reserved int64
}

// download fetches a package's registry document, retrying failures that may be transient.
// The caller gives doc.reserved back to the budget once it is done with the document.
func download(pack string) (document, error) {
	delay := retryDelay
	reserve := firstReservation
	rateLimits := 0
	for attempt := 1; ; {
		doc, err := fetch(pack, reserve)
		var retryable retryableError
		switch {
		case err == nil:
			return doc, nil
		case errors.Is(err, errOutgrown):
			reserve = largerReservation(reserve)
			rateLimits = 0
		case errors.Is(err, errRateLimited):
			if rateLimits == maxRateLimits {
				return document{}, fmt.Errorf("rate limited after %d retries: %s", rateLimits, pack)
			}
			rateLimits++
			backoff := rateLimitDelay * time.Duration(rateLimits)
			log.Printf("Rate limited for %s, retrying in %v (attempt %d/%d)", pack, backoff, rateLimits, maxRateLimits)
			time.Sleep(backoff)
		case errors.As(err, &retryable) && attempt < downloadAttempts:
			attempt++
			log.Printf("Download of %s failed, retrying in %v (attempt %d/%d): %v", pack, delay, attempt, downloadAttempts, err)
			time.Sleep(delay)
			delay *= 2
			rateLimits = 0
		default:
			return document{}, err
		}
	}
}

// fetch requests a document once, holding reserve bytes of the budget. It gives them back if it fails.
func fetch(pack string, reserve int64) (doc document, err error) {
	if err := budget.Acquire(context.Background(), reserve); err != nil {
		return document{}, err
	}
	defer func() {
		if err != nil {
			budget.Release(reserve)
		}
	}()
	npm, err := request(pack, reserve)
	return document{Npm: npm, reserved: reserve}, err
}

// request sends one registry request and decodes the answer as it arrives, up to limit bytes.
func request(pack string, limit int64) (types.Npm, error) {
	npmURL := os.Getenv("NPM_URL")
	if npmURL == "" {
		npmURL = "http://localhost:5984/npm/"
	}
	couchLogin := os.Getenv("COUCH_LOGIN")
	couchPassword := os.Getenv("COUCH_PASSWORD")

	if !strings.Contains(npmURL, "registry.npmjs.org") {
		pack = url.QueryEscape(pack)
	}
	url := fmt.Sprintf("%s%s", npmURL, pack)

	// NPM_URL fixes the host; the package name only extends the path.
	req, err := http.NewRequest("GET", url, nil) //nolint:gosec // G704: host comes from operator config
	if err != nil {
		return types.Npm{}, err
	}

	if couchLogin != "" && couchPassword != "" {
		auth := couchLogin + ":" + couchPassword
		encodedAuth := base64.StdEncoding.EncodeToString([]byte(auth))
		req.Header.Set("Authorization", "Basic "+encodedAuth)
	}

	resp, err := httpClient.Do(req) //nolint:gosec // G704: host comes from operator config
	if err != nil {
		return types.Npm{}, retryableError{err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		switch resp.StatusCode {
		case 404:
			return types.Npm{}, fmt.Errorf("%w: %s (%s)", tools.ErrPackageNotFound, pack, resp.Status)
		case 429:
			return types.Npm{}, errRateLimited
		default:
			err := fmt.Errorf("can't fetch package: %s (%s)", pack, resp.Status)
			if resp.StatusCode >= 500 {
				return types.Npm{}, retryableError{err}
			}
			return types.Npm{}, err
		}
	}

	body := newReservedReader(resp.Body, limit)
	result, err := decodeDocument(body)
	if body.outgrown {
		return types.Npm{}, errOutgrown
	}
	if err != nil {
		return types.Npm{}, retryableError{fmt.Errorf("can't decode response body for %s: %w", pack, err)}
	}
	// A 200 without a package name holds nothing to store.
	if result.Name == "" {
		return types.Npm{}, retryableError{fmt.Errorf("registry returned no package document for %s", pack)}
	}

	return result, nil
}
