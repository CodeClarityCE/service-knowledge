package php

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CodeClarityCE/service-knowledge/src/utilities/tools"
	"github.com/sirupsen/logrus"
)

// packagistURL is the Packagist v2 metadata endpoint; tests point it at a fake registry.
var packagistURL = "https://repo.packagist.org/p2/"

// Shared HTTP client with connection pooling and timeout
var httpClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	},
}

// PackagistPackage represents a package from Packagist API
type PackagistPackage struct {
	Package PackagistPackageDetails `json:"package"`
}

type PackagistPackageDetails struct {
	Name        string                          `json:"name"`
	Description string                          `json:"description"`
	Time        string                          `json:"time"`
	Type        string                          `json:"type"`
	Keywords    []string                        `json:"keywords"`
	Homepage    string                          `json:"homepage"`
	Repository  string                          `json:"repository"`
	Versions    map[string]PackagistVersionInfo `json:"versions"`
}

type PackagistVersionInfo struct {
	Name               string            `json:"name"`
	Version            string            `json:"version"`
	VersionNormalized  string            `json:"version_normalized"`
	Source             PackagistSource   `json:"source"`
	Dist               PackagistDist     `json:"dist"`
	Require            any               `json:"require"`     // Can be map[string]string or string
	RequireDev         any               `json:"require-dev"` // Can be map[string]string or string
	Suggest            any               `json:"suggest"`     // Can be map[string]string or string
	Provide            any               `json:"provide"`     // Can be map[string]string or string
	Replace            any               `json:"replace"`     // Can be map[string]string or string
	Conflict           any               `json:"conflict"`    // Can be map[string]string or string
	Time               string            `json:"time"`
	Type               string            `json:"type"`
	Extra              any               `json:"extra"` // Can be string or map
	InstallationSource string            `json:"installation-source"`
	Autoload           any               `json:"autoload"` // Can be map or string
	NotificationUrl    string            `json:"notification-url"`
	License            any               `json:"license"` // Can be string or []string
	Authors            []PackagistAuthor `json:"authors"`
	Description        string            `json:"description"`
	Keywords           []string          `json:"keywords"`
	Homepage           string            `json:"homepage"`
	Support            any               `json:"support"`   // Can be map or string
	Funding            any               `json:"funding"`   // Can be string or []PackagistFunding
	Abandoned          any               `json:"abandoned"` // true, or the name of the package to use instead
}

type PackagistSource struct {
	Type      string `json:"type"`
	Url       string `json:"url"`
	Reference string `json:"reference"`
}

type PackagistDist struct {
	Type      string `json:"type"`
	Url       string `json:"url"`
	Reference string `json:"reference"`
	Shasum    string `json:"shasum"`
}

type PackagistAuthor struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Homepage string `json:"homepage"`
	Role     string `json:"role"`
}

type PackagistFunding struct {
	Type string `json:"type"`
	Url  string `json:"url"`
}

func downloadPackagist(packageName string) (*PackagistPackage, error) {
	return downloadPackagistWithRetry(packageName, 0)
}

func downloadPackagistWithRetry(packageName string, retryCount int) (*PackagistPackage, error) {
	packageName = strings.TrimSpace(packageName)

	apiUrl := fmt.Sprintf("%s%s.json", packagistURL, url.QueryEscape(packageName))

	req, err := http.NewRequest("GET", apiUrl, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CodeClarity/1.0")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		switch resp.StatusCode {
		case 404:
			return nil, fmt.Errorf("%w: %s", tools.ErrPackageNotFound, packageName)
		case 429:
			if retryCount >= 3 {
				return nil, fmt.Errorf("rate limited after %d retries: %s", retryCount, packageName)
			}
			backoff := time.Duration(30*(retryCount+1)) * time.Second
			log.Printf("Rate limited for %s, retrying in %v (attempt %d/3)", packageName, backoff, retryCount+1)
			time.Sleep(backoff)
			return downloadPackagistWithRetry(packageName, retryCount+1)
		default:
			return nil, fmt.Errorf("failed to fetch package %s: HTTP %d", packageName, resp.StatusCode)
		}
	}

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("Error reading response for package %s: %v", packageName, err)
		return nil, err
	}

	return parsePackagist(packageName, body)
}

// parsePackagist reads a Packagist v2 metadata response for one package.
func parsePackagist(packageName string, body []byte) (*PackagistPackage, error) {
	// Packagist v2 API returns packages in a wrapper object
	var wrapper struct {
		Minified string                  `json:"minified"`
		Packages map[string][]rawVersion `json:"packages"`
	}

	err := json.Unmarshal(body, &wrapper)
	if err != nil {
		log.Printf("Error unmarshaling response for package %s: %v", packageName, err)
		return nil, err
	}

	// Extract package versions
	rawVersions, ok := wrapper.Packages[packageName]
	if !ok {
		return nil, fmt.Errorf("package %s not found in response", packageName)
	}

	if len(rawVersions) == 0 {
		return nil, fmt.Errorf("no versions found for package %s", packageName)
	}

	if wrapper.Minified == minifiedFormat {
		rawVersions = expandMinified(rawVersions)
	}
	versions := make([]PackagistVersionInfo, len(rawVersions))
	for i, raw := range rawVersions {
		if versions[i], err = decodeVersion(raw); err != nil {
			logrus.WithField("package", packageName).WithError(err).Error("Could not read a Packagist version")
			return nil, err
		}
	}

	// Convert to our internal format
	result := &PackagistPackage{
		Package: PackagistPackageDetails{
			Name:     packageName,
			Versions: make(map[string]PackagistVersionInfo),
		},
	}

	// Process versions and extract package metadata from latest stable version
	var latestStable *PackagistVersionInfo
	for _, version := range versions {
		result.Package.Versions[version.Version] = version

		// Track latest stable version for metadata
		if !strings.Contains(version.Version, "-") && !strings.Contains(version.Version, "dev") {
			if latestStable == nil || version.Time > latestStable.Time {
				latestStable = &version
			}
		}
	}

	// Use latest stable version for package metadata, or first version if no stable found
	if latestStable == nil && len(versions) > 0 {
		latestStable = &versions[0]
	}

	if latestStable != nil {
		result.Package.Description = latestStable.Description
		result.Package.Homepage = latestStable.Homepage
		result.Package.Keywords = latestStable.Keywords
		result.Package.Type = latestStable.Type
		result.Package.Time = latestStable.Time
	}

	return result, nil
}

// minifiedFormat marks a response whose versions list only what changed from the version before.
const minifiedFormat = "composer/2.0"

// unsetJSON is the encoded value that removes an inherited field in a minified response.
const unsetJSON = `"__unset"`

// rawVersion is one version entry of a Packagist response, field by field as encoded.
type rawVersion map[string]json.RawMessage

// expandMinified gives each version the fields it inherits, as Composer's MetadataMinifier::expand does.
func expandMinified(versions []rawVersion) []rawVersion {
	expanded := make([]rawVersion, len(versions))
	current := rawVersion{}
	for i, version := range versions {
		next := maps.Clone(current)
		for key, value := range version {
			if string(value) == unsetJSON {
				delete(next, key)
				continue
			}
			next[key] = value
		}
		expanded[i] = next
		current = next
	}
	return expanded
}

// decodeVersion reads one version's fields into a PackagistVersionInfo.
func decodeVersion(raw rawVersion) (PackagistVersionInfo, error) {
	var version PackagistVersionInfo
	data, err := json.Marshal(raw)
	if err != nil {
		return version, err
	}
	err = json.Unmarshal(data, &version)
	return version, err
}

// NormalizeDependencies converts various dependency formats to a consistent map[string]string
func NormalizeDependencies(deps any) map[string]string {
	if deps == nil {
		return nil
	}

	switch d := deps.(type) {
	case map[string]any:
		result := make(map[string]string)
		for k, v := range d {
			if str, ok := v.(string); ok {
				result[k] = str
			}
		}
		return result
	case map[string]string:
		return d
	case string:
		// If it's a single string, return empty map
		return make(map[string]string)
	default:
		return nil
	}
}

// deprecation returns the message for a version of an abandoned package, or "" when it is not abandoned.
func (v PackagistVersionInfo) deprecation() string {
	switch abandoned := v.Abandoned.(type) {
	case bool:
		if abandoned {
			return "This package is abandoned. No replacement was suggested."
		}
	case string:
		if abandoned != "" {
			return fmt.Sprintf("This package is abandoned. Use %s instead.", abandoned)
		}
	}
	return ""
}

// NormalizeFunding converts various funding formats to a consistent structure
func NormalizeFunding(funding any) any {
	if funding == nil {
		return nil
	}

	switch f := funding.(type) {
	case string:
		// If it's a string URL, convert to single funding object
		return []map[string]string{
			{"type": "custom", "url": f},
		}
	case []any:
		// Already an array, return as is
		return f
	case map[string]any:
		// Single funding object, wrap in array
		return []any{f}
	default:
		return funding
	}
}
