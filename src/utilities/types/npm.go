package types

import (
	"strings"
	"time"

	semver "github.com/CodeClarityCE/utility-node-semver"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
)

type Npm struct {
	Name        string                `json:"name"`
	Description string                `json:"description"`
	Revision    string                `json:"_rev"`
	Homepage    string                `json:"homepage"`
	Versions    map[string]NpmVersion `json:"versions"`
	Time        map[string]time.Time  `json:"time"`
	Repository  any                   `json:"repository"`
	Keywords    any                   `json:"keywords"`
	DistTags    map[string]string     `json:"dist-tags"`
	Maintainers []Maintainers         `json:"maintainers"`
	Author      any                   `json:"author"`
	License     any                   `json:"license"`
	Licenses    []LicenseNpm          `json:"licenses"`
}

type NpmVersion struct {
	Version              string            `json:"version"`
	Author               any               `json:"author"`
	Engines              any               `json:"engines"`
	Dist                 Dist              `json:"dist"`
	License              any               `json:"license"`
	Licenses             any               `json:"licenses"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     any               `json:"peerDependencies"`
	PeerDependenciesMeta any               `json:"peerDependenciesMeta"`
	BundleDependencies   any               `json:"bundleDependencies"`
	BundledDependencies  any               `json:"bundledDependencies"`
	OptionalDependencies any               `json:"optionalDependencies"`
	Deprecated           any               `json:"deprecated"`
	Scripts              map[string]any    `json:"scripts"`
	GitHead              string            `json:"gitHead"`
}

// VersionInstallScriptKey is the version extra key that says whether the version declares an install script.
const VersionInstallScriptKey = "has_install_script"

// VersionGitHeadKey is the version extra key holding the commit npm recorded at publish time.
const VersionGitHeadKey = "git_head"

// installScripts are the lifecycle scripts npm runs when it installs a package.
var installScripts = []string{"preinstall", "install", "postinstall"}

// HasInstallScript reports whether the version declares a non-empty preinstall, install or postinstall script.
func HasInstallScript(version NpmVersion) bool {
	for _, name := range installScripts {
		if script, ok := version.Scripts[name].(string); ok && strings.TrimSpace(script) != "" {
			return true
		}
	}
	return false
}

// InstallScripts returns only the scripts HasInstallScript reads.
func InstallScripts(scripts map[string]any) map[string]any {
	var kept map[string]any
	for _, name := range installScripts {
		if script, ok := scripts[name]; ok {
			if kept == nil {
				kept = map[string]any{}
			}
			kept[name] = script
		}
	}
	return kept
}

type LicenseNpm struct {
	Type string `json:"type"`
	Url  string `json:"url"`
}

type Repository struct {
	Type      string `json:"type"`
	Url       string `json:"url"`
	Directory string `json:"directory"`
}

type Dist struct {
	Shasum     string      `json:"shasum"`
	Tarball    string      `json:"tarball"`
	Integrity  string      `json:"integrity"`
	Signatures []Signature `json:"signatures"`
}

type Signature struct {
	Keyid string
	Sig   string
}

type Maintainers struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type Author struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

func GetLatestVersion(npmVersions map[string]NpmVersion) string {
	versions := []string{}

	for key := range npmVersions {
		// We don't consider pre release as the latest version
		if strings.Contains(npmVersions[key].Version, "-") {
			continue
		}
		versions = append(versions, npmVersions[key].Version)
	}

	versions, err := semver.SortStrings(-1, versions)
	if err != nil {
		return ""
	}
	if len(versions) == 0 {
		return ""
	}
	return versions[0]
}

func ConvertNpmVersion(npm Npm) []knowledge.Version {
	var versions []knowledge.Version

	for key := range npm.Versions {
		var version knowledge.Version
		version.Version = npm.Versions[key].Version

		version.Dependencies = npm.Versions[key].Dependencies
		version.DevDependencies = npm.Versions[key].DevDependencies

		var author string
		author_value, ok := npm.Author.(Author)
		if ok {
			author = author_value.Name
		} else {
			author_value, ok := npm.Author.(string)
			if ok {
				author = author_value
			}
		}

		version.Extra = map[string]any{
			"Engines":               npm.Versions[key].Engines,
			"Author":                author,
			"Dist":                  npm.Versions[key].Dist,
			"PeerDependencies":      npm.Versions[key].PeerDependencies,
			"BundleDependencies":    npm.Versions[key].BundleDependencies,
			"BundledDependencies":   npm.Versions[key].BundledDependencies,
			"PeerDependenciesMeta":  npm.Versions[key].PeerDependenciesMeta,
			"OptionalDependencies":  npm.Versions[key].OptionalDependencies,
			"Deprecated":            npm.Versions[key].Deprecated,
			"Time":                  npm.Time[key],
			VersionInstallScriptKey: HasInstallScript(npm.Versions[key]),
		}
		if expr := NpmLicenseExpression(npm.Versions[key].License, npm.Versions[key].Licenses); expr != "" {
			version.Extra[VersionLicenseKey] = expr
		}
		if gitHead := npm.Versions[key].GitHead; gitHead != "" {
			version.Extra[VersionGitHeadKey] = gitHead
		}
		versions = append(versions, version)
	}
	return versions
}

func CleanName(value string) string {
	name := strings.ReplaceAll(value, "/", ":")
	name = strings.ReplaceAll(name, "~", ":")
	return name
}

// func ConvertNpmMaintainers(maintainers []Maintainers) []string {
// 	var maintainers_concatenated []string
// 	for _, maintainer := range maintainers {
// 		maintainers_concatenated = append(maintainers_concatenated, maintainer.Name+":"+maintainer.Email)
// 	}
// 	return maintainers_concatenated
// }

// func ConvertNpmDistTags(dist map[string]string) []string {
// 	var dist_tags []string

// 	for key, value := range dist {
// 		dist_tags = append(dist_tags, key+":"+value)
// 	}
// 	return dist_tags
// }

// func ConvertNpmEngines(engines map[string]string) []string {
// 	var engines_concatenated []string

// 	for key, value := range engines {
// 		engines_concatenated = append(engines_concatenated, key+":"+value)
// 	}
// 	return engines_concatenated
// }
