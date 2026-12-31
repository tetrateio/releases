package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRouterPromotionInventory(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router"]
	const tag = "v0.2.0-alpha.14"
	platforms := []string{"darwin-arm64", "linux-amd64", "linux-arm64"}
	if !slices.Equal(p.Platforms, platforms) {
		t.Fatalf("platforms: %v", p.Platforms)
	}
	// Core, the default Programs, the conformance vectors, the conformance
	// runner, the charts, the CRD file and kubernetes.json.
	parts := []string{"core", "decision", "files", "guardrails", "hello", "llm", "mcp", "reqlog", "routing", "search", "switchyard", "tare"}
	want := []string{
		"catalog.json", "pins.json", "router-vectors-" + tag + ".tar.gz",
		"router-helm-0.2.0-alpha.14.tgz", "router-crds-helm-0.2.0-alpha.14.tgz",
		"router-crds-" + tag + ".yaml", "kubernetes.json",
	}
	for _, platform := range platforms {
		want = append(want, "router-conformance-"+tag+"-"+platform)
	}
	for _, part := range parts {
		for _, platform := range platforms {
			want = append(want, part+"-"+tag+"-"+platform+".tar.gz")
		}
	}
	got := p.ExtraFileNames(tag)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("promotion files differ:\n got %v\nwant %v", got, want)
	}
}

func TestRouterPromotion(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router"]
	tag := "v0.2.0-alpha.15"
	if err := p.CheckTag("v1.2.3-rc-test.1"); err != nil {
		t.Fatal(err)
	}
	files := append([]string{}, p.ExtraFileNames(tag)...)
	for _, pl := range p.Platforms {
		files = append(files, p.AssetName(tag, pl))
	}
	// 8 shared files, 12 part archives and the conformance runner per platform, 1 binary per platform.
	if len(p.Platforms) != 3 || len(files) != 8+13*3+3 {
		t.Fatalf("payloads: %d", len(files))
	}
	for _, tc := range []struct {
		name, missing, badSum, badIdentity string
		draft                              bool
		releaseTag, tag, want              string
	}{
		{name: "success", tag: tag, releaseTag: tag},
		{name: "missing SDK", tag: tag, releaseTag: tag, missing: "router-sdk-" + tag + ".tar.gz", want: "has no router-sdk-"},
		{name: "missing SDK bundle", tag: tag, releaseTag: tag, missing: "router-sdk-" + tag + ".tar.gz.sigstore.json", want: "has no router-sdk-" + tag + ".tar.gz.sigstore.json"},
		{name: "changed SDK", tag: tag, releaseTag: tag, badSum: "router-sdk-" + tag + ".tar.gz", want: "does not match"},
		{name: "missing", tag: tag, releaseTag: tag, missing: "catalog.json", want: "has no catalog.json"},
		{name: "missing files", tag: tag, releaseTag: tag, missing: "files-v0.2.0-alpha.15-linux-amd64.tar.gz", want: "has no files-v0.2.0-alpha.15-linux-amd64.tar.gz"},
		{name: "missing guardrails bundle", tag: tag, releaseTag: tag, missing: "guardrails-v0.2.0-alpha.15-darwin-arm64.tar.gz.sigstore.json", want: "has no guardrails-v0.2.0-alpha.15-darwin-arm64.tar.gz.sigstore.json"},
		{name: "missing chart", tag: tag, releaseTag: tag, missing: "router-helm-0.2.0-alpha.15.tgz", want: "has no router-helm-0.2.0-alpha.15.tgz"},
		{name: "missing CRD bundle", tag: tag, releaseTag: tag, missing: "router-crds-v0.2.0-alpha.15.yaml.sigstore.json", want: "has no router-crds-v0.2.0-alpha.15.yaml.sigstore.json"},
		{name: "missing license", tag: tag, releaseTag: tag, missing: "LICENSE", want: "has no LICENSE"},
		{name: "missing license bundle", tag: tag, releaseTag: tag, missing: "LICENSE.sigstore.json", want: "has no LICENSE.sigstore.json"},
		{name: "checksum", tag: tag, releaseTag: tag, badSum: "catalog.json", want: "catalog.json does not match"},
		{name: "identity", tag: tag, releaseTag: tag, badIdentity: "catalog.json", want: "signature of catalog.json does not verify"},
		{name: "draft", tag: tag, releaseTag: tag, draft: true, want: "is a draft"},
		{name: "wrong tag", tag: tag, releaseTag: "v1.0.0", want: "does not match"},
		{name: "invalid tag", tag: "v0.2.0/evil", want: "not a release tag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := dryRunRouter(t, p, routerSource{
				tag: tc.tag, releaseTag: tc.releaseTag, draft: tc.draft,
				missing: tc.missing, badSum: tc.badSum, badIdentity: tc.badIdentity,
			})
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

type routerSource struct {
	tag, releaseTag, missing, badSum, badIdentity, extra string
	draft                                                bool
}

func dryRunRouter(t *testing.T, p Product, src routerSource) error {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "products.json"), b, 0644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := `#!/bin/sh
bundle=""; identity=""; issuer=""; repo=""; ref=""; trigger=""
while [ "$#" -gt 0 ]; do
 case "$1" in
 --bundle) bundle="$2"; shift;; --certificate-identity) identity="$2"; shift;;
 --certificate-oidc-issuer) issuer="$2"; shift;; --certificate-github-workflow-repository) repo="$2"; shift;;
 --certificate-github-workflow-ref) ref="$2"; shift;; --certificate-github-workflow-trigger) trigger="$2"; shift;; esac; shift
done
[ "$(cat "$bundle")" = good ] && [ "$identity" = "https://github.com/tetrateio/router/.github/workflows/release.yml@refs/tags/TAG" ] && [ "$issuer" = "https://token.actions.githubusercontent.com" ] && [ "$repo" = "tetrateio/router" ] && [ "$ref" = "refs/tags/TAG" ] && [ "$trigger" = push ]
`
	script = strings.ReplaceAll(script, "TAG", src.tag)
	if err := os.WriteFile(filepath.Join(bin, "cosign"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	contents := map[string]string{}
	files := append(p.ExtraFileNames(src.tag), "LICENSE")
	for _, pl := range p.Platforms {
		files = append(files, p.AssetName(src.tag, pl))
	}
	var sums strings.Builder
	for _, f := range files {
		contents[f] = "bytes " + f
		h := sha256.Sum256([]byte(contents[f]))
		if f == src.badSum {
			h = sha256.Sum256([]byte("wrong"))
		}
		fmt.Fprintf(&sums, "%x  %s\n", h, f)
		contents[p.BundleName(f)] = "good"
	}
	contents[p.Checksums] = sums.String()
	contents[p.BundleName(p.Checksums)] = "good"
	if src.badIdentity != "" {
		contents[p.BundleName(src.badIdentity)] = "wrong"
	}
	delete(contents, src.missing)
	if src.extra != "" {
		contents[src.extra] = "unlisted"
	}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/releases/tags/"):
			rel := Release{Tag: src.releaseTag, Draft: src.draft, Prerelease: true}
			for f := range contents {
				rel.Assets = append(rel.Assets, ReleaseAsset{Name: f, URL: server.URL + "/asset/" + f})
			}
			json.NewEncoder(w).Encode(rel)
		case strings.Contains(r.URL.Path, "/git/ref/tags/"):
			fmt.Fprint(w, `{"object":{"sha":"abc","type":"commit"}}`)
		case strings.HasPrefix(r.URL.Path, "/asset/"):
			fmt.Fprint(w, contents[strings.TrimPrefix(r.URL.Path, "/asset/")])
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := githubClient
	githubClient = func() (*GitHub, error) { return &GitHub{API: server.URL, HTTP: server.Client()}, nil }
	defer func() { githubClient = old }()
	return run(context.Background(), dir, "tetrateio/releases", "router", src.tag, true)
}

func routerSBOMs(tag string) []string {
	var out []string
	for _, subject := range []string{
		"darwin-arm64", "linux-amd64", "linux-arm64",
		"controller-linux-amd64", "controller-linux-arm64",
		"dataplane-linux-amd64", "dataplane-linux-arm64",
	} {
		out = append(out, "router-sbom-"+tag+"-"+subject+".spdx.json")
	}
	return out
}

func TestRouterSBOMInventory(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router"]
	for _, tc := range []struct {
		tag  string
		want bool
	}{
		{"v0.1.0", false},
		{"v0.2.0-alpha.3", false},
		{"v0.2.0-alpha.21", false},
		{"v0.2.0-alpha.22", true},
		{"v0.2.0-alpha.100", true},
		{"v0.2.0-rc.1", true},
		{"v0.2.0", true},
		{"v0.3.0-alpha.1", true},
	} {
		var got []string
		for _, f := range p.ExtraFileNames(tc.tag) {
			if strings.HasPrefix(f, "router-sbom-") {
				got = append(got, f)
			}
		}
		var want []string
		if tc.want {
			want = routerSBOMs(tc.tag)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.tag, got, want)
		}
	}
}

func TestRouterSBOMPromotion(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router"]
	const tag = "v0.2.0-alpha.22"
	refused := func(t *testing.T, src routerSource, want string) {
		t.Helper()
		src.tag, src.releaseTag = tag, tag
		if err := dryRunRouter(t, p, src); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %s", err, want)
		}
	}
	t.Run("success", func(t *testing.T) {
		if err := dryRunRouter(t, p, routerSource{tag: tag, releaseTag: tag}); err != nil {
			t.Fatal(err)
		}
	})
	for _, doc := range routerSBOMs(tag) {
		bundle := doc + ".sigstore.json"
		t.Run(doc, func(t *testing.T) {
			refused(t, routerSource{missing: doc}, "has no "+doc)
			refused(t, routerSource{missing: bundle}, "has no "+bundle)
			refused(t, routerSource{badSum: doc}, doc+" does not match")
			refused(t, routerSource{badIdentity: doc}, "signature of "+doc+" does not verify")
		})
	}
	unlisted := "router-sbom-" + tag + "-windows-amd64.spdx.json"
	t.Run("unlisted platform", func(t *testing.T) {
		refused(t, routerSource{extra: unlisted}, unlisted+" for platform windows-amd64")
	})
	t.Run("earlier release", func(t *testing.T) {
		const old = "v0.2.0-alpha.21"
		extra := "router-sbom-" + old + "-windows-amd64.spdx.json"
		if err := dryRunRouter(t, p, routerSource{tag: old, releaseTag: old, extra: extra}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRouterPrerelease(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products["router"]
	tag := "v0.2.0-alpha.14"
	dir := t.TempDir()
	files := p.ExtraFileNames(tag)
	for _, pl := range p.Platforms {
		files = append(files, p.AssetName(tag, pl))
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := buildManifest(p, "router", "tetrateio/releases", tag, Release{Prerelease: false}, "abc", dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !m.Prerelease || len(m.ExtraFiles) != 7+13*3 {
		t.Fatalf("manifest: %+v", m)
	}
	idx := Index{}
	if err := idx.Add(IndexVersion{Version: tag, Prerelease: m.Prerelease}); err != nil {
		t.Fatal(err)
	}
	if idx.Latest.Stable != nil || idx.Latest.Prerelease == nil {
		t.Fatalf("latest: %+v", idx.Latest)
	}
	var requests []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		requests = append(requests, body)
		fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	gh := &GitHub{API: server.URL, HTTP: server.Client()}
	if _, err := gh.CreateDraft(context.Background(), "x/y", "router/"+tag, "router", "", m.Prerelease); err != nil {
		t.Fatal(err)
	}
	if _, err := gh.Publish(context.Background(), "x/y", 1, "abc", false); err != nil {
		t.Fatal(err)
	}
	if requests[0]["prerelease"] != true || requests[1]["make_latest"] != "false" {
		t.Fatalf("requests: %v", requests)
	}
}

// A source release with a platform that products.json does not list is
// refused before any file is downloaded.
func TestRouterRefusesUnlistedPlatform(t *testing.T) {
	dir := t.TempDir()
	b, err := os.ReadFile("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"darwin-arm64",
        "linux-amd64",
        "linux-arm64"`, `"darwin-arm64",
        "linux-amd64"`, 1))
	if err = os.WriteFile(filepath.Join(dir, "products.json"), b, 0644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "cosign"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	tag := "v0.2.0-alpha.6"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/releases/tags/"):
			json.NewEncoder(w).Encode(Release{Tag: tag, Prerelease: true, Assets: []ReleaseAsset{{Name: "router-" + tag + "-linux-arm64"}}})
		case strings.Contains(r.URL.Path, "/git/ref/tags/"):
			fmt.Fprint(w, `{"object":{"sha":"abc","type":"commit"}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := githubClient
	githubClient = func() (*GitHub, error) { return &GitHub{API: server.URL, HTTP: server.Client()}, nil }
	defer func() { githubClient = old }()
	err = run(context.Background(), dir, "tetrateio/releases", "router", tag, true)
	if err == nil || !strings.Contains(err.Error(), "router-"+tag+"-linux-arm64 for platform linux-arm64") {
		t.Fatalf("got %v", err)
	}
}
