package js

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"

	"github.com/CodeClarityCE/service-knowledge/src/utilities/types"
)

// maxSharedStrings bounds the table of shared strings, which only costs memory when every string differs.
const maxSharedStrings = 50_000

// decodeDocument decodes one registry document as it arrives, with the rules of json.Unmarshal.
// Legacy error reporting is off because it buffers and checks the whole document first.
func decodeDocument(body io.Reader) (types.Npm, error) {
	var result types.Npm
	seen := map[string]string{}
	compactVersions := jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, version *types.NpmVersion) error {
		// The alias has no custom decoder, so this is the default decoding.
		type plain types.NpmVersion
		if err := jsonv2.UnmarshalDecode(dec, (*plain)(version)); err != nil {
			return err
		}
		version.Dependencies = shareStrings(version.Dependencies, seen)
		version.DevDependencies = shareStrings(version.DevDependencies, seen)
		version.Scripts = types.InstallScripts(version.Scripts)
		return nil
	})
	err := jsonv2.UnmarshalRead(body, &result, json.DefaultOptionsV1(),
		json.ReportErrorsWithLegacySemantics(false), jsonv2.WithUnmarshalers(compactVersions))
	return result, err
}

// shareStrings copies a dependency map so equal names and ranges use one string across versions.
func shareStrings(dependencies map[string]string, seen map[string]string) map[string]string {
	if dependencies == nil {
		return nil
	}
	share := func(s string) string {
		if shared, ok := seen[s]; ok {
			return shared
		}
		if len(seen) < maxSharedStrings {
			seen[s] = s
		}
		return s
	}
	shared := make(map[string]string, len(dependencies))
	for name, version := range dependencies {
		shared[share(name)] = share(version)
	}
	return shared
}
