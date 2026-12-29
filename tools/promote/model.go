package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Products is products.json: what this repository publishes.
type Products struct {
	SchemaVersion     int                `json:"schemaVersion"`
	PackageRepository PackageRepository  `json:"packageRepository"`
	Products          map[string]Product `json:"products"`
}

// PackageRepository is the key that signs the apt and dnf metadata. tools/repo
// uses it.
type PackageRepository struct {
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
}

// Product describes one product: where its releases are built and who signs
// them.
type Product struct {
	Summary      string   `json:"summary"`
	Source       string   `json:"source"`
	RepositoryID string   `json:"repositoryID,omitempty"`
	TagPrefix    string   `json:"tagPrefix"`
	SourceTag    string   `json:"sourceTag"`
	Platforms    []string `json:"platforms"`
	// StrictPlatforms makes promotion refuse a source release that has a
	// binary or per-platform file for a platform not in Platforms.
	StrictPlatforms bool `json:"strictPlatforms,omitempty"`
	// Order is how the index orders the versions and picks the latest
	// stable release and prerelease. Empty orders by semantic version.
	// "published" also orders by semantic version, except that two
	// prereleases of the same major.minor.patch are ordered by the time
	// they were promoted here, newest first. It is for a product whose
	// prerelease tags do not sort by age, such as v0.17.0-pre6e631b8.
	Order      string    `json:"order,omitempty"`
	Asset      string    `json:"asset"`
	ExtraFiles []string  `json:"extraFiles,omitempty"`
	Checksums  string    `json:"checksums"`
	Signature  Signature `json:"signature"`
	Packages   *Packages `json:"packages,omitempty"`
}

// OrderPublished orders the prereleases of one version by the time each
// was promoted.
const OrderPublished = "published"

// Packages are the Linux packages of each release, one per platform and
// format.
type Packages struct {
	Asset     string   `json:"asset"`
	Platforms []string `json:"platforms"`
	Formats   []string `json:"formats"`
}

// Signature is how every file of a release is signed.
type Signature struct {
	Bundle   string `json:"bundle"`
	Issuer   string `json:"issuer"`
	Identity string `json:"identity"`
	Trigger  string `json:"trigger"`
	// Ref is the git ref of the workflow run that signed, as the
	// certificate records it. Empty is refs/tags/{version}: the release tag
	// itself. A product that signs from a branch, such as refs/heads/main,
	// names it here.
	Ref string `json:"ref,omitempty"`
}

func loadProducts(path string) (Products, error) {
	var p Products
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("%s: %w", path, err)
	}
	if p.SchemaVersion != 1 {
		return p, fmt.Errorf("%s: schemaVersion %d is not 1", path, p.SchemaVersion)
	}
	for name, pr := range p.Products {
		if err := pr.check(); err != nil {
			return p, fmt.Errorf("%s: products.%s: %w", path, name, err)
		}
	}
	return p, nil
}

// check refuses an order or a signer ref that promotion does not know.
func (p Product) check() error {
	if p.Order != "" && p.Order != OrderPublished {
		return fmt.Errorf("order %q is not empty or %q", p.Order, OrderPublished)
	}
	if r := p.Signature.Ref; r != "" && !strings.HasPrefix(r, "refs/tags/") && !strings.HasPrefix(r, "refs/heads/") {
		return fmt.Errorf("signature.ref %q is not a refs/tags/ or refs/heads/ ref", r)
	}
	return nil
}

// AssetName is the file name of the binary of a version for a platform.
func (p Product) AssetName(version, platform string) string {
	return strings.NewReplacer("{version}", version, "{platform}", platform).Replace(p.Asset)
}

// PackageName is the file name of the package of a version for a platform
// and a format.
func (p Product) PackageName(version, platform, format string) string {
	return strings.NewReplacer("{version}", version, "{platform}", platform, "{format}", format).Replace(p.Packages.Asset)
}

// PackageFiles lists the package file names of a version. It is empty when
// the product has no packages.
func (p Product) PackageFiles(version string) []Package {
	if p.Packages == nil {
		return nil
	}
	var out []Package
	for _, pl := range p.Packages.Platforms {
		for _, f := range p.Packages.Formats {
			out = append(out, Package{Name: p.PackageName(version, pl, f), Platform: pl, Format: f})
		}
	}
	return out
}

// ExtraFileNames expands per-platform and version patterns. {bareVersion} is
// the version without its leading v, as Helm chart archives are named.
func (p Product) ExtraFileNames(version string) []string {
	var files []string
	for _, pattern := range p.ExtraFiles {
		// Earlier Router releases shipped before the Program authoring kit.
		if pattern == "router-sdk-{version}.tar.gz" && semver.Compare(version, "v0.2.0-alpha.15") < 0 {
			continue
		}
		pattern = strings.ReplaceAll(pattern, "{bareVersion}", strings.TrimPrefix(version, "v"))
		if strings.Contains(pattern, "{platform}") {
			for _, platform := range p.Platforms {
				files = append(files, strings.NewReplacer("{version}", version, "{platform}", platform).Replace(pattern))
			}
		} else {
			files = append(files, strings.ReplaceAll(pattern, "{version}", version))
		}
	}
	return files
}

// UnlistedPlatformAsset returns an error when StrictPlatforms is set and one
// of the names matches the binary pattern or a per-platform extra file
// pattern of version for a platform that is not in Platforms.
func (p Product) UnlistedPlatformAsset(version string, names []string) error {
	if !p.StrictPlatforms {
		return nil
	}
	listed := map[string]bool{}
	for _, pl := range p.Platforms {
		listed[pl] = true
	}
	var res []*regexp.Regexp
	for _, pattern := range append([]string{p.Asset}, p.ExtraFiles...) {
		if !strings.Contains(pattern, "{platform}") {
			continue
		}
		pattern = strings.ReplaceAll(pattern, "{bareVersion}", strings.TrimPrefix(version, "v"))
		q := regexp.QuoteMeta(strings.ReplaceAll(pattern, "{version}", version))
		q = strings.ReplaceAll(q, regexp.QuoteMeta("{platform}"), "([a-z0-9]+-[a-z0-9_]+)")
		res = append(res, regexp.MustCompile("^"+q+"$"))
	}
	for _, n := range names {
		for _, re := range res {
			if m := re.FindStringSubmatch(n); m != nil && !listed[m[1]] {
				return fmt.Errorf("source release has %s for platform %s, which is not in the platforms of the product in products.json (%v): add the platform there or remove the asset from the source release", n, m[1], p.Platforms)
			}
		}
	}
	return nil
}

// BundleName is the sigstore bundle of a file.
func (p Product) BundleName(asset string) string {
	return strings.ReplaceAll(p.Signature.Bundle, "{asset}", asset)
}

// Identity is the exact signer identity of a version.
func (p Product) Identity(version string) string {
	return strings.ReplaceAll(p.Signature.Identity, "{version}", version)
}

// versionKey preserves the original tag for downloads and signature checks.
// BoE uses the Envoy version and a numeric prerelease counter.
func versionKey(tag string) string {
	if v, ok := strings.CutPrefix(tag, "envoy-"); ok {
		return "v" + v
	}
	return tag
}

// WorkflowRef is the git ref that the certificate of a version must name.
func (p Product) WorkflowRef(version string) string {
	ref := p.Signature.Ref
	if ref == "" {
		ref = "refs/tags/{version}"
	}
	return strings.ReplaceAll(ref, "{version}", version)
}

// CheckTag refuses a tag that the product does not release.
func (p Product) CheckTag(tag string) error {
	re, err := regexp.Compile(p.SourceTag)
	if err != nil {
		return fmt.Errorf("sourceTag: %w", err)
	}
	key := tag
	if p.Source == boeSource {
		key = versionKey(tag)
	}
	if !re.MatchString(tag) || !semver.IsValid(key) {
		return fmt.Errorf("tag %q is not a release tag of %s", tag, p.Source)
	}
	return nil
}

// Manifest is <product>/<version>.json. It is written once.
type Manifest struct {
	SchemaVersion int         `json:"schemaVersion"`
	Product       string      `json:"product"`
	Version       string      `json:"version"`
	Prerelease    bool        `json:"prerelease"`
	PublishedAt   time.Time   `json:"publishedAt"`
	Source        Source      `json:"source"`
	Signer        Signer      `json:"signer"`
	Release       string      `json:"release"`
	Assets        []Asset     `json:"assets"`
	Packages      []Package   `json:"packages,omitempty"`
	ExtraFiles    []ExtraFile `json:"extraFiles,omitempty"`
	Checksums     FileRef     `json:"checksums"`
	License       FileRef     `json:"license"`
}

// Source is where the release was built.
type Source struct {
	Repo         string    `json:"repo"`
	RepositoryID string    `json:"repositoryID,omitempty"`
	Tag          string    `json:"tag"`
	Commit       string    `json:"commit"`
	PublishedAt  time.Time `json:"publishedAt"`
}

// Signer is the exact identity that signed every file.
type Signer struct {
	Issuer   string `json:"issuer"`
	Identity string `json:"identity"`
}

// Asset is one binary.
type Asset struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	URL      string `json:"url"`
	Bundle   string `json:"bundle"`
}

// ExtraFile is a signed release file without a binary platform role.
type ExtraFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
	Bundle string `json:"bundle"`
}

// Package is one Linux package. Format is deb or rpm.
type Package struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Format   string `json:"format"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	URL      string `json:"url"`
	Bundle   string `json:"bundle"`
}

// FileRef is a file of the release and its bundle, when it has one.
type FileRef struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
	URL    string `json:"url"`
	Bundle string `json:"bundle,omitempty"`
}

// Index is <product>/index.json.
type Index struct {
	SchemaVersion int            `json:"schemaVersion"`
	Product       string         `json:"product"`
	Latest        Latest         `json:"latest"`
	Versions      []IndexVersion `json:"versions"`
}

// Latest names the newest stable release and the newest prerelease.
type Latest struct {
	Stable     *string `json:"stable"`
	Prerelease *string `json:"prerelease"`
}

// IndexVersion is one entry of the index.
type IndexVersion struct {
	Version     string            `json:"version"`
	Prerelease  bool              `json:"prerelease"`
	PublishedAt time.Time         `json:"publishedAt"`
	Manifest    string            `json:"manifest"`
	Extensions  []ExtensionTarget `json:"extensions,omitempty"`
}

func manifestPath(dir, product, version string) string {
	return filepath.Join(dir, product, version+".json")
}

func indexPath(dir, product string) string {
	return filepath.Join(dir, product, "index.json")
}

func loadIndex(path, product string) (Index, error) {
	idx := Index{SchemaVersion: 1, Product: product}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return idx, nil
	}
	if err != nil {
		return idx, err
	}
	if product == boeProduct {
		var prior Index
		if err := jsonv2.Unmarshal(b, &prior, jsonv2.RejectUnknownMembers(true)); err != nil {
			return idx, fmt.Errorf("%s: %w", path, err)
		}
		if prior.SchemaVersion != 1 || prior.Product != product {
			return idx, fmt.Errorf("%s: unexpected BoE index schema or product", path)
		}
		seen := map[string]bool{}
		for _, e := range prior.Versions {
			if !strings.HasPrefix(e.Version, "envoy-") || !semver.IsValid(versionKey(e.Version)) || !e.Prerelease ||
				e.Manifest != e.Version+".json" || len(e.Extensions) == 0 || seen[e.Version] {
				return idx, fmt.Errorf("%s: invalid or duplicate release %s", path, e.Version)
			}
			seen[e.Version] = true
		}
		return prior, nil
	}
	if err := json.Unmarshal(b, &idx); err != nil {
		return idx, fmt.Errorf("%s: %w", path, err)
	}
	if idx.Product != product {
		return idx, fmt.Errorf("%s names product %q, not %q", path, idx.Product, product)
	}
	return idx, nil
}

// Add puts a version into the index, keeps the versions newest first in the
// order of the product and recomputes the latest stable and prerelease.
// Adding a version that is already there with the same manifest is a no-op.
func (idx *Index) Add(v IndexVersion, order string) error {
	if idx.Product == boeProduct {
		if err := checkBOETargets(idx.Versions, v); err != nil {
			return err
		}
	}
	for _, e := range idx.Versions {
		if e.Version == v.Version {
			if e.Manifest != v.Manifest || e.Prerelease != v.Prerelease || !slices.Equal(e.Extensions, v.Extensions) {
				return fmt.Errorf("index already has %s with other content", v.Version)
			}
			return nil
		}
	}
	idx.Versions = append(idx.Versions, v)
	sort.SliceStable(idx.Versions, func(i, j int) bool {
		return newer(idx.Versions[i], idx.Versions[j], order)
	})
	idx.Latest = Latest{}
	for _, e := range idx.Versions {
		ver := e.Version
		if e.Prerelease {
			if idx.Latest.Prerelease == nil {
				idx.Latest.Prerelease = &ver
			}
		} else if idx.Latest.Stable == nil {
			idx.Latest.Stable = &ver
		}
	}
	return nil
}

// newer reports whether a sorts before b in the index of a product with
// the given order.
func newer(a, b IndexVersion, order string) bool {
	ka, kb := versionKey(a.Version), versionKey(b.Version)
	if order == OrderPublished && baseVersion(ka) == baseVersion(kb) &&
		semver.Prerelease(ka) != "" && semver.Prerelease(kb) != "" &&
		!a.PublishedAt.Equal(b.PublishedAt) {
		return a.PublishedAt.After(b.PublishedAt)
	}
	return semver.Compare(ka, kb) > 0
}

// baseVersion is vMAJOR.MINOR.PATCH of a version, without its prerelease.
func baseVersion(v string) string {
	c := semver.Canonical(v)
	return strings.TrimSuffix(c, semver.Prerelease(c))
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
