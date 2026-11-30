package js

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// download fetches a package's registry document, retrying failures that may be transient.
func download(pack string) (types.Npm, error) {
	delay := retryDelay
	for attempt := 1; ; attempt++ {
		result, err := downloadWithRetry(pack, 0)
		var retryable retryableError
		if err == nil || !errors.As(err, &retryable) || attempt == downloadAttempts {
			return result, err
		}
		log.Printf("Download of %s failed, retrying in %v (attempt %d/%d): %v", pack, delay, attempt+1, downloadAttempts, err)
		time.Sleep(delay)
		delay *= 2
	}
}

func downloadWithRetry(pack string, retryCount int) (types.Npm, error) {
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
			if retryCount >= 3 {
				return types.Npm{}, fmt.Errorf("rate limited after %d retries: %s", retryCount, pack)
			}
			backoff := time.Duration(30*(retryCount+1)) * time.Second
			log.Printf("Rate limited for %s, retrying in %v (attempt %d/3)", pack, backoff, retryCount+1)
			time.Sleep(backoff)
			return downloadWithRetry(pack, retryCount+1)
		default:
			err := fmt.Errorf("can't fetch package: %s (%s)", pack, resp.Status)
			if resp.StatusCode >= 500 {
				return types.Npm{}, retryableError{err}
			}
			return types.Npm{}, err
		}
	}

	var result types.Npm
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return types.Npm{}, retryableError{fmt.Errorf("can't read response body for %s: %w", pack, err)}
	}
	err = json.Unmarshal(body, &result)
	if err != nil {
		return types.Npm{}, retryableError{fmt.Errorf("can't unmarshal response body for %s: %w", pack, err)}
	}
	// A 200 without a package name holds nothing to store.
	if result.Name == "" {
		return types.Npm{}, retryableError{fmt.Errorf("registry returned no package document for %s", pack)}
	}

	return result, nil
}
