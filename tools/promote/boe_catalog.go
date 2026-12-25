package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// ExtensionTarget is a lookup hint. A consumer still verifies the selected
// release, catalog, archive and producer signatures.
type ExtensionTarget struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Platform     string `json:"platform"`
	EnvoyVersion string `json:"envoyVersion"`
	EnvoyCommit  string `json:"envoyCommit"`
	Archive      string `json:"archive"`
	SHA256       string `json:"sha256"`
}

type boeRuntime struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

type boeCatalog = boeRelease[boeHost]

type boeRelease[H any] struct {
	Format     int         `json:"format"`
	Tag        string      `json:"tag"`
	Envoy      boeRuntime  `json:"envoy"`
	Extensions []boeNative `json:"extensions"`
	Hosts      []H         `json:"hosts,omitempty"`
}

type boeNative struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Language string `json:"language"`
	Build    string `json:"build"`
	License  string `json:"license"`
	Upstream struct {
		Repository string `json:"repository"`
		Commit     string `json:"commit"`
		Path       string `json:"path"`
		Version    string `json:"version"`
	} `json:"upstream"`
	PatchLevel int `json:"patch_level"`
	Patches    []struct {
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
	} `json:"patches"`
	Artifacts []boeArtifact `json:"artifacts"`
}

type boeArtifact struct {
	Platform      string `json:"platform"`
	File          string `json:"file"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	Library       string `json:"library"`
	LibrarySHA256 string `json:"library_sha256"`
}

type boeHost struct {
	Host           string `json:"host"`
	HostVersion    string `json:"hostVersion"`
	UpstreamCommit string `json:"upstreamCommit"`
	PatchLevel     int    `json:"patchLevel"`
	SDKCommit      string `json:"sdkCommit"`
	Platform       string `json:"platform"`
	Child          string `json:"child"`
	Factory        string `json:"factory"`
	Schema         string `json:"schema"`
	Library        string `json:"library"`
	Status         string `json:"status"`
}

var boePlatform = regexp.MustCompile("^[a-z0-9]+/[a-z0-9_]+$")

// Match the signed catalog against the complete, independently reviewed list
// of archive names in products.json. Neither list may silently add a target.
func boeTargets(work string, m Manifest) ([]ExtensionTarget, error) {
	b, err := os.ReadFile(filepath.Join(work, boeCatalogName))
	if err != nil {
		return nil, err
	}
	cat, bundles, err := decodeBOECatalog(b)
	if err != nil {
		return nil, fmt.Errorf("decode BoE catalog: %w", err)
	}
	if cat.Tag != m.Version || !strings.HasPrefix(m.Version, "envoy-"+cat.Envoy.Version+"-boe.") || !boeSHA1.MatchString(cat.Envoy.Commit) {
		return nil, errors.New("BoE catalog tag or Envoy identity mismatch")
	}
	if len(cat.Extensions) == 0 {
		return nil, errors.New("unexpected BoE catalog format or missing entries")
	}
	remaining := make(map[string]Asset)
	platforms := make(map[string]bool)
	for _, a := range m.Assets {
		if _, duplicate := remaining[a.Name]; duplicate {
			return nil, fmt.Errorf("repeated BoE release file %s", a.Name)
		}
		remaining[a.Name] = a
		platforms[a.Platform] = true
	}
	for _, a := range m.ExtraFiles {
		if a.Name != boeCatalogName {
			if _, duplicate := remaining[a.Name]; duplicate {
				return nil, fmt.Errorf("repeated BoE release file %s", a.Name)
			}
			remaining[a.Name] = Asset{Name: a.Name, Size: a.Size, SHA256: a.SHA256}
		}
	}
	var targets []ExtensionTarget
	add := func(names []string, version, platform, archive string) error {
		a, ok := remaining[archive]
		key := strings.ReplaceAll(platform, "/", "-")
		if !ok || !boePlatform.MatchString(platform) || !platforms[key] || (a.Platform != "" && a.Platform != key) {
			return fmt.Errorf("unlisted, duplicate or wrong platform archive %s", archive)
		}
		delete(remaining, archive)
		for _, name := range names {
			targets = append(targets, ExtensionTarget{
				Name: name, Version: version, Platform: key,
				EnvoyVersion: cat.Envoy.Version, EnvoyCommit: cat.Envoy.Commit,
				Archive: archive, SHA256: a.SHA256,
			})
		}
		return nil
	}
	seen := map[string]bool{}
	for _, e := range cat.Extensions {
		up := e.Upstream
		if seen[e.Name] || len(e.Artifacts) == 0 || !boeSHA1.MatchString(up.Commit) || e.PatchLevel < 1 ||
			e.Version != fmt.Sprintf("%s-g%.12s-p%d", up.Version, up.Commit, e.PatchLevel) ||
			e.Build != "rust-envoy" || e.Language != "rust" || e.License == "" || up.Path != "extensions/"+e.Name ||
			up.Repository != "https://github.com/tetratelabs/built-on-envoy" {
			return nil, fmt.Errorf("invalid native extension %s", e.Name)
		}
		seen[e.Name] = true
		for _, a := range e.Artifacts {
			asset := remaining[a.File]
			if a.File != e.Name+"-"+e.Version+"-"+strings.ReplaceAll(a.Platform, "/", "-")+".tar.xz" ||
				a.SHA256 != asset.SHA256 || a.Size != asset.Size || a.Library != "lib"+e.Name+".so" || !boeSHA256.MatchString(a.LibrarySHA256) {
				return nil, fmt.Errorf("BoE catalog archive mismatch for %s", a.File)
			}
			if err := add([]string{e.Name}, e.Version, a.Platform, a.File); err != nil {
				return nil, err
			}
			if err := checkBOENative(work, cat.Envoy, e, a); err != nil {
				return nil, fmt.Errorf("%s: %w", a.File, err)
			}
		}
	}
	for _, h := range cat.Hosts {
		if h.Host != "composer" || h.Child != "coraza-waf" || h.Factory != h.Child+".deferred" ||
			h.Status != "released" || h.Library != "libcomposer.so" || h.Schema != "schemas/coraza.json" ||
			h.SDKCommit != cat.Envoy.Commit || !boeSHA1.MatchString(h.UpstreamCommit) || h.PatchLevel < 1 || h.PatchLevel > 3 ||
			!strings.HasSuffix(h.HostVersion, fmt.Sprintf("-g%.12s-p%d", h.UpstreamCommit, h.PatchLevel)) {
			return nil, fmt.Errorf("invalid BoE host for %s on %s", h.Child, h.Platform)
		}
		file := h.Host + "-" + h.HostVersion + "-" + strings.ReplaceAll(h.Platform, "/", "-") + ".tar.zst"
		if err := add([]string{h.Child}, h.HostVersion, h.Platform, file); err != nil {
			return nil, err
		}
		if err := checkBOEComposer(filepath.Join(work, file), h); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	for _, bundle := range bundles {
		file := bundle.Archive.File
		names, err := bundle.checkSplit(work, cat.Envoy, remaining[file])
		if err != nil {
			return nil, fmt.Errorf("split Composer: %w", err)
		}
		for _, name := range names {
			if seen[name] {
				return nil, fmt.Errorf("duplicate native and Composer target %s", name)
			}
			seen[name] = true
		}
		if err := add(names, bundle.HostVersion, bundle.Platform, file); err != nil {
			return nil, err
		}
	}
	if len(remaining) != 0 {
		return nil, errors.New("BoE catalog does not list every release archive")
	}
	return targets, nil
}

// A given extension version must identify the same bytes on every release
// targeting the same Envoy build and platform.
func checkBOETargets(existing []IndexVersion, next IndexVersion) error {
	type key struct{ name, version, platform, envoyVersion, envoyCommit string }
	seen := map[key]ExtensionTarget{}
	for _, v := range append(slices.Clone(existing), next) {
		thisTag := map[key]bool{}
		for _, x := range v.Extensions {
			if x.Name == "" || !semver.IsValid("v"+x.Version) || !strings.HasPrefix(v.Version, "envoy-"+x.EnvoyVersion+"-boe.") ||
				!boeSHA1.MatchString(x.EnvoyCommit) || !boeSHA256.MatchString(x.SHA256) || x.Archive == "" || x.Platform == "" {
				return fmt.Errorf("invalid extension target in %s", v.Version)
			}
			k := key{x.Name, x.Version, x.Platform, x.EnvoyVersion, x.EnvoyCommit}
			if prev, ok := seen[k]; thisTag[k] || (ok && prev != x) {
				return fmt.Errorf("conflicting BoE target %s@%s on %s for Envoy %s", x.Name, x.Version, x.Platform, x.EnvoyVersion)
			}
			thisTag[k], seen[k] = true, x
		}
	}
	return nil
}
