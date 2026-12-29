package main

import (
	"slices"
	"testing"
)

func TestBOETags(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router-boe"]
	idx := Index{Product: "router-boe"}
	for _, tag := range []string{"envoy-1.40.2-boe.2", "envoy-1.40.2-boe.10", "envoy-1.39.4-boe.11"} {
		if err := p.CheckTag(tag); err != nil {
			t.Fatal(err)
		}
		if err := idx.Add(IndexVersion{Version: tag, Prerelease: true}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if idx.Latest.Prerelease == nil || *idx.Latest.Prerelease != "envoy-1.40.2-boe.10" || idx.Latest.Stable != nil {
		t.Fatalf("bad order: %+v", idx)
	}
	for _, tag := range []string{"envoy-1.40.2-boe.0", "envoy-1.40.2-boe.01", "envoy-01.40.2-boe.1", "v1.40.2-boe.1", "envoy-1.40.2-boe.1/other"} {
		if p.CheckTag(tag) == nil {
			t.Errorf("accepted %q", tag)
		}
	}
	const tag = "envoy-1.40.2-boe.1"
	if ps.Products["router"].CheckTag(tag) == nil {
		t.Fatal("Router accepted a BoE tag")
	}
	if p.Identity(tag) != "https://github.com/tetrateio/router-boe/.github/workflows/release.yml@refs/tags/"+tag {
		t.Fatal("wrong workflow")
	}
	if !slices.Contains(p.ExtraFileNames(tag), "extensions.json") {
		t.Fatal("missing extension catalog")
	}
}

func TestBOEReleaseFiles(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router-boe"]
	const tag = "envoy-1.40.2-boe.3"
	files := p.ExtraFileNames(tag)
	for _, platform := range p.Platforms {
		files = append(files, p.AssetName(tag, platform))
	}
	want := []string{"composer-0.15.0-dev-g3a394651506a-p5-darwin-arm64.tar.zst",
		"extensions.json",
		"ip-restriction-0.2.0-g3a394651506a-p2-darwin-arm64.tar.xz",
		"ip-restriction-0.2.0-g3a394651506a-p2-linux-amd64.tar.xz",
		"switchyard-0.1.1-g63b011399afc-p2-darwin-arm64.tar.xz",
		"switchyard-0.1.1-g63b011399afc-p2-linux-amd64.tar.xz"}
	slices.Sort(files)
	if !slices.Equal(files, want) {
		t.Fatalf("release files %v", files)
	}
	if err := p.UnlistedPlatformAsset(tag, []string{"switchyard-0.1.1-g63b011399afc-p2-linux-arm64.tar.xz"}); err == nil {
		t.Fatal("accepted an unlisted platform")
	}
}
