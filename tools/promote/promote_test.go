package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tetrate(t *testing.T) Product {
	t.Helper()
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := ps.Products["tetrate"]
	if !ok {
		t.Fatal("products.json has no tetrate")
	}
	return p
}

func TestProductNames(t *testing.T) {
	p := tetrate(t)
	if got := p.AssetName("v0.1.0-alpha.3", "darwin-arm64"); got != "tetrate-v0.1.0-alpha.3-darwin-arm64" {
		t.Errorf("asset %q", got)
	}
	if got := p.PackageName("v0.1.0-alpha.3", "linux-arm64", "rpm"); got != "tetrate-v0.1.0-alpha.3-linux-arm64.rpm" {
		t.Errorf("package %q", got)
	}
	if got := len(p.PackageFiles("v0.1.0-alpha.3")); got != 4 {
		t.Errorf("%d package files, want 4", got)
	}
	if got := (Product{}).PackageFiles("v1.0.0"); got != nil {
		t.Errorf("a product without packages lists %v", got)
	}
	if got := p.BundleName("checksums.txt"); got != "checksums.txt.sigstore.json" {
		t.Errorf("bundle %q", got)
	}
	if got := p.Identity("v0.1.0-alpha.3"); got != "https://github.com/tetrateio/cli/.github/workflows/release.yml@refs/tags/v0.1.0-alpha.3" {
		t.Errorf("identity %q", got)
	}
}

func TestCheckTag(t *testing.T) {
	p := tetrate(t)
	for _, ok := range []string{"v0.1.0", "v0.1.0-alpha.3", "v1.2.3-rc.1"} {
		if err := p.CheckTag(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.1.0", "v0.1", "tetrate/v0.1.0", "v0.1.0-alpha.3 ", "v0.1.0/../x", "programs/llm/v0.1.0"} {
		if p.CheckTag(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoadProductsRefusesUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "products.json")
	if err := os.WriteFile(path, []byte(`{"schemaVersion":1,"products":{},"extra":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProducts(path); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestIndexAdd(t *testing.T) {
	at := time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)
	idx := Index{SchemaVersion: 1, Product: "tetrate"}
	add := func(v string, pre bool) {
		t.Helper()
		if err := idx.Add(IndexVersion{Version: v, Prerelease: pre, PublishedAt: at, Manifest: v + ".json"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	add("v0.1.0-alpha.3", true)
	if idx.Latest.Stable != nil || idx.Latest.Prerelease == nil || *idx.Latest.Prerelease != "v0.1.0-alpha.3" {
		t.Fatalf("latest %+v", idx.Latest)
	}
	add("v0.1.0-alpha.10", true) // semantic order, not string order
	add("v0.1.0", false)
	add("v0.2.0-beta.1", true)
	var order []string
	for _, v := range idx.Versions {
		order = append(order, v.Version)
	}
	if got := strings.Join(order, " "); got != "v0.2.0-beta.1 v0.1.0 v0.1.0-alpha.10 v0.1.0-alpha.3" {
		t.Errorf("order %s", got)
	}
	if *idx.Latest.Stable != "v0.1.0" || *idx.Latest.Prerelease != "v0.2.0-beta.1" {
		t.Errorf("latest stable %s prerelease %s", *idx.Latest.Stable, *idx.Latest.Prerelease)
	}
	// The same entry again is a no-op; other content is refused.
	add("v0.1.0", false)
	if len(idx.Versions) != 4 {
		t.Errorf("%d versions after a repeated add", len(idx.Versions))
	}
	if err := idx.Add(IndexVersion{Version: "v0.1.0", Prerelease: true, Manifest: "v0.1.0.json"}, ""); err == nil {
		t.Error("changed entry accepted")
	}
}

func TestLoadIndex(t *testing.T) {
	dir := t.TempDir()
	idx, err := loadIndex(indexPath(dir, "tetrate"), "tetrate")
	if err != nil || len(idx.Versions) != 0 || idx.SchemaVersion != 1 {
		t.Fatalf("missing index: %+v %v", idx, err)
	}
	if err := writeJSON(indexPath(dir, "tetrate"), Index{SchemaVersion: 1, Product: "other"}); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIndex(indexPath(dir, "tetrate"), "tetrate"); err == nil {
		t.Error("index of another product accepted")
	}
}

func TestReadChecksums(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checksums.txt")
	if err := os.WriteFile(path, []byte("aaa  tetrate-v1-linux-amd64\nbbb *tetrate-v1-darwin-arm64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sums, err := readChecksums(path)
	if err != nil || sums["tetrate-v1-linux-amd64"] != "aaa" || sums["tetrate-v1-darwin-arm64"] != "bbb" {
		t.Fatalf("%v %v", sums, err)
	}
	if err := os.WriteFile(path, []byte("only-one-field\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readChecksums(path); err == nil {
		t.Error("malformed line accepted")
	}
}

func TestBuildManifest(t *testing.T) {
	p := tetrate(t)
	work := t.TempDir()
	for _, pl := range p.Platforms {
		if err := os.WriteFile(filepath.Join(work, p.AssetName("v0.1.0-alpha.3", pl)), []byte(pl), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, pk := range p.PackageFiles("v0.1.0-alpha.3") {
		if err := os.WriteFile(filepath.Join(work, pk.Name), []byte(pk.Name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 7, 1, 2, 3, 0, time.UTC)
	src := Release{Prerelease: true, PublishedAt: time.Date(2026, 11, 6, 6, 40, 0, 0, time.UTC)}
	m, err := buildManifest(p, "tetrate", "tetrateio/releases", "v0.1.0-alpha.3", src, "955bd3f", work, now)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Prerelease || m.Source.Repo != "tetrateio/cli" || m.Source.Commit != "955bd3f" || !m.PublishedAt.Equal(now) {
		t.Errorf("manifest %+v", m)
	}
	if len(m.Assets) != 3 {
		t.Fatalf("%d assets", len(m.Assets))
	}
	a := m.Assets[0]
	if a.Platform != "darwin-arm64" || a.Size != int64(len("darwin-arm64")) || len(a.SHA256) != 64 {
		t.Errorf("asset %+v", a)
	}
	wantURL := "https://github.com/tetrateio/releases/releases/download/tetrate/v0.1.0-alpha.3/tetrate-v0.1.0-alpha.3-darwin-arm64"
	if a.URL != wantURL || a.Bundle != wantURL+".sigstore.json" {
		t.Errorf("urls %s %s", a.URL, a.Bundle)
	}
	if len(m.Packages) != 4 {
		t.Fatalf("%d packages", len(m.Packages))
	}
	pk := m.Packages[1]
	if pk.Name != "tetrate-v0.1.0-alpha.3-linux-amd64.rpm" || pk.Platform != "linux-amd64" || pk.Format != "rpm" || pk.Size != int64(len(pk.Name)) || len(pk.SHA256) != 64 {
		t.Errorf("package %+v", pk)
	}
	pkURL := "https://github.com/tetrateio/releases/releases/download/tetrate/v0.1.0-alpha.3/" + pk.Name
	if pk.URL != pkURL || pk.Bundle != pkURL+".sigstore.json" {
		t.Errorf("package urls %s %s", pk.URL, pk.Bundle)
	}
	if m.Release != "https://github.com/tetrateio/releases/releases/tag/tetrate/v0.1.0-alpha.3" {
		t.Errorf("release %s", m.Release)
	}
	if m.Signer.Identity != p.Identity("v0.1.0-alpha.3") {
		t.Errorf("signer %s", m.Signer.Identity)
	}
}

func TestReleaseBody(t *testing.T) {
	b := releaseBody("tetrate", "v0.1.0-alpha.3", "tetrateio/cli", "955bd3f", "# notes\n")
	for _, want := range []string{"promoted from release v0.1.0-alpha.3 of tetrateio/cli (commit 955bd3f)", "tetrate/v0.1.0-alpha.3.json", "# notes"} {
		if !strings.Contains(b, want) {
			t.Errorf("body lacks %q:\n%s", want, b)
		}
	}
}

func TestServiceArchives(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	const tag = "v1.2.3-tetrate.1.abcdef012345"
	for _, name := range []string{"rls", "sr"} {
		t.Run(name, func(t *testing.T) {
			p, ok := ps.Products[name]
			if !ok {
				t.Fatalf("products.json has no %s", name)
			}
			if err := p.CheckTag(tag); err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{"v1.2.3", "v1.2.3-tetrate.1.zzz", name + "/" + tag} {
				if p.CheckTag(bad) == nil {
					t.Errorf("accepted source tag %q", bad)
				}
			}
			source := "tetrateio/" + name
			if p.Source != source || p.TagPrefix != name+"/" {
				t.Errorf("source %q, tag prefix %q", p.Source, p.TagPrefix)
			}
			if p.Identity(tag) != "https://github.com/"+source+"/.github/workflows/release.yml@refs/tags/"+tag ||
				p.Signature.Issuer != "https://token.actions.githubusercontent.com" || p.Signature.Trigger != "push" {
				t.Errorf("unexpected signer %+v", p.Signature)
			}
			if strings.Join(p.Platforms, " ") != "darwin-arm64 linux-amd64 linux-arm64" {
				t.Errorf("platforms %v", p.Platforms)
			}
			for _, platform := range p.Platforms {
				want := name + "-" + platform + ".tar.xz"
				if got := p.AssetName(tag, platform); got != want || p.BundleName(got) != want+".sigstore.json" {
					t.Errorf("asset %q, bundle %q", got, p.BundleName(got))
				}
			}
			if name == "sr" && strings.Join(p.ExtraFileNames(tag), " ") != "manifest.json" {
				t.Error("sr needs the signed manifest for the extracted executable hashes")
			}
			if p.Checksums != "checksums.txt" || p.BundleName(p.Checksums) != "checksums.txt.sigstore.json" {
				t.Errorf("checksums %q, bundle %q", p.Checksums, p.BundleName(p.Checksums))
			}
		})
	}
}

// The guard service is built in tetrateio/fraser by its own workflow, not by
// a release.yml of its own repository.
func TestGuardService(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := ps.Products["guard-service"]
	if !ok {
		t.Fatal("products.json has no guard-service")
	}
	const tag = "v0.1.0-tetrate.1.1fd28a3421a8"
	if err := p.CheckTag(tag); err != nil {
		t.Fatal(err)
	}
	// fraser's own release tags must never pass as guard-service releases.
	for _, bad := range []string{"v0.17.3", "v0.18.0-pre1fd28a3421a8", "guard-service/" + tag} {
		if p.CheckTag(bad) == nil {
			t.Errorf("accepted source tag %q", bad)
		}
	}
	if p.Source != "tetrateio/fraser" || p.TagPrefix != "guard-service/" {
		t.Errorf("source %q, tag prefix %q", p.Source, p.TagPrefix)
	}
	if p.Identity(tag) != "https://github.com/tetrateio/fraser/.github/workflows/guard-service-release.yaml@refs/tags/"+tag ||
		p.Signature.Issuer != "https://token.actions.githubusercontent.com" || p.Signature.Trigger != "push" {
		t.Errorf("unexpected signer %+v", p.Signature)
	}
	if strings.Join(p.Platforms, " ") != "darwin-arm64 linux-amd64 linux-arm64" {
		t.Errorf("platforms %v", p.Platforms)
	}
	for _, platform := range p.Platforms {
		want := "guard-service-" + platform + ".tar.xz"
		if got := p.AssetName(tag, platform); got != want || p.BundleName(got) != want+".sigstore.json" {
			t.Errorf("asset %q, bundle %q", got, p.BundleName(got))
		}
	}
	if len(p.ExtraFileNames(tag)) != 0 || p.Checksums != "checksums.txt" {
		t.Errorf("extra files %v, checksums %q", p.ExtraFileNames(tag), p.Checksums)
	}
}
