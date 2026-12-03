package types

import (
	"encoding/json"
	"testing"
)

// A trimmed npm registry document: one version published with gitHead, one without.
const npmRegistryDocument = `{
	"name": "left-pad",
	"versions": {
		"1.3.0": {"version": "1.3.0", "gitHead": "2fca6157b6fe2f6c8e3d6a2b4e5f1c0d9a8b7c6d"},
		"1.0.0": {"version": "1.0.0"}
	}
}`

func TestNpmVersionKeepsGitHeadInExtra(t *testing.T) {
	var doc Npm
	if err := json.Unmarshal([]byte(npmRegistryDocument), &doc); err != nil {
		t.Fatalf("parse registry document: %v", err)
	}

	extras := map[string]map[string]any{}
	for _, v := range ConvertNpmVersion(doc) {
		extras[v.Version] = v.Extra
	}

	if got := extras["1.3.0"][VersionGitHeadKey]; got != "2fca6157b6fe2f6c8e3d6a2b4e5f1c0d9a8b7c6d" {
		t.Errorf("1.3.0 git_head = %v, want the registry gitHead", got)
	}
	if got, ok := extras["1.0.0"][VersionGitHeadKey]; ok {
		t.Errorf("1.0.0 has git_head %v, want no key", got)
	}
}
