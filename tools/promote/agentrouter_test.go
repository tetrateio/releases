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
	"strings"
	"testing"
	"time"
)

func agentrouter(t *testing.T) Product {
	t.Helper()
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := ps.Products["agentrouter"]
	if !ok {
		t.Fatal("products.json has no agentrouter")
	}
	return p
}

func TestAgentRouterProduct(t *testing.T) {
	p := agentrouter(t)
	for _, ok := range []string{"v0.17.0", "v0.17.0-pre6e631b8"} {
		if err := p.CheckTag(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"v0.17.0-pre6e631b", "v0.17.0-pre6E631B8", "v0.17.0-rc.1", "agentrouter/v0.17.0", "v0.17"} {
		if p.CheckTag(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	const tag = "v0.17.0-pre6e631b8"
	if got := p.AssetName(tag, "linux-arm64"); got != "tetrate-agentrouter-v0.17.0-pre6e631b8-linux-arm64" {
		t.Errorf("asset %q", got)
	}
	if got := p.Identity(tag); got != "https://github.com/tetrateio/fraser/.github/workflows/release-cli-extension.yaml@refs/heads/main" {
		t.Errorf("identity %q", got)
	}
	if got := p.WorkflowRef(tag); got != "refs/heads/main" {
		t.Errorf("workflow ref %q", got)
	}
	if p.Signature.Trigger != "workflow_dispatch" || p.Order != OrderPublished || !p.StrictPlatforms {
		t.Errorf("product %+v", p)
	}
}

func TestWorkflowRefDefaultsToTheTag(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range ps.Products {
		if name == "agentrouter" {
			continue
		}
		if p.Signature.Ref != "" || p.Order != "" {
			t.Errorf("%s: ref %q, order %q", name, p.Signature.Ref, p.Order)
		}
		if got := p.WorkflowRef("v1.2.3"); got != "refs/tags/v1.2.3" {
			t.Errorf("%s: workflow ref %q", name, got)
		}
	}
}

func TestLoadProductsRefusesUnknownOrderAndRef(t *testing.T) {
	for _, product := range []string{
		`{"order":"date"}`,
		`{"signature":{"ref":"main"}}`,
		`{"signature":{"ref":"refs/pull/1/merge"}}`,
	} {
		path := filepath.Join(t.TempDir(), "products.json")
		if err := os.WriteFile(path, []byte(`{"schemaVersion":1,"products":{"x":`+product+`}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadProducts(path); err == nil {
			t.Errorf("%s accepted", product)
		}
	}
}

func TestIndexAddPublishedOrder(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }
	// Promoted in this order. The hex of the candidates sorts the other way,
	// the v0.16.2 hotfix comes after v0.17.0, and v0.18.0-pre9999999 comes
	// before v0.17.1.
	promoted := []IndexVersion{
		{Version: "v0.17.0-pref000000", Prerelease: true, PublishedAt: day(1)},
		{Version: "v0.17.0-pre0000000", Prerelease: true, PublishedAt: day(2)},
		{Version: "v0.17.0", PublishedAt: day(3)},
		{Version: "v0.18.0-pre9999999", Prerelease: true, PublishedAt: day(4)},
		{Version: "v0.16.2", PublishedAt: day(5)},
		{Version: "v0.17.1", PublishedAt: day(6)},
		{Version: "v0.18.0-pre1111111", Prerelease: true, PublishedAt: day(7)},
	}
	build := func(order string) Index {
		idx := Index{SchemaVersion: 1, Product: "agentrouter"}
		for _, v := range promoted {
			v.Manifest = v.Version + ".json"
			if err := idx.Add(v, order); err != nil {
				t.Fatal(err)
			}
		}
		return idx
	}
	versions := func(idx Index) string {
		var out []string
		for _, v := range idx.Versions {
			out = append(out, v.Version)
		}
		return strings.Join(out, " ")
	}

	idx := build(OrderPublished)
	want := "v0.18.0-pre1111111 v0.18.0-pre9999999 v0.17.1 v0.17.0 v0.17.0-pre0000000 v0.17.0-pref000000 v0.16.2"
	if got := versions(idx); got != want {
		t.Errorf("published order\n got %s\nwant %s", got, want)
	}
	if *idx.Latest.Prerelease != "v0.18.0-pre1111111" || *idx.Latest.Stable != "v0.17.1" {
		t.Errorf("published latest stable %s prerelease %s", *idx.Latest.Stable, *idx.Latest.Prerelease)
	}

	// The hotfix of an older line never becomes the latest stable release.
	idx = Index{SchemaVersion: 1, Product: "agentrouter"}
	for _, v := range []IndexVersion{
		{Version: "v0.17.0", PublishedAt: day(1), Manifest: "v0.17.0.json"},
		{Version: "v0.16.2", PublishedAt: day(2), Manifest: "v0.16.2.json"},
	} {
		if err := idx.Add(v, OrderPublished); err != nil {
			t.Fatal(err)
		}
	}
	if *idx.Latest.Stable != "v0.17.0" {
		t.Errorf("hotfix: latest stable %s", *idx.Latest.Stable)
	}

	// The default stays semantic, which picks the wrong candidate here.
	idx = build("")
	if *idx.Latest.Prerelease != "v0.18.0-pre9999999" {
		t.Errorf("semantic latest prerelease %s", *idx.Latest.Prerelease)
	}
}

// TestAgentRouterDryRun promotes a candidate in dry-run mode against a fake
// GitHub and a fake cosign that accepts only the branch signer of fraser.
func TestAgentRouterDryRun(t *testing.T) {
	p := agentrouter(t)
	const tag = "v0.17.0-pre6e631b8"
	dir := t.TempDir()
	b, err := os.ReadFile("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "products.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := `#!/bin/sh
identity=""; issuer=""; repo=""; ref=""; trigger=""
while [ "$#" -gt 0 ]; do
 case "$1" in
 --certificate-identity) identity="$2"; shift;; --certificate-oidc-issuer) issuer="$2"; shift;;
 --certificate-github-workflow-repository) repo="$2"; shift;;
 --certificate-github-workflow-ref) ref="$2"; shift;; --certificate-github-workflow-trigger) trigger="$2"; shift;; esac; shift
done
[ "$identity" = "https://github.com/tetrateio/fraser/.github/workflows/release-cli-extension.yaml@refs/heads/main" ] && [ "$issuer" = "https://token.actions.githubusercontent.com" ] && [ "$repo" = "tetrateio/fraser" ] && [ "$ref" = "refs/heads/main" ] && [ "$trigger" = workflow_dispatch ]
`
	if err := os.WriteFile(filepath.Join(bin, "cosign"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	contents := map[string]string{}
	var sums strings.Builder
	for _, pl := range p.Platforms {
		f := p.AssetName(tag, pl)
		contents[f] = "bytes " + f
		contents[p.BundleName(f)] = "bundle"
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(contents[f])), f)
	}
	contents[p.Checksums] = sums.String()
	contents[p.BundleName(p.Checksums)] = "bundle"
	// Other files of the fraser release are not promoted.
	contents["fraser-chart-v0.17.0-pre6e631b8.tgz"] = "chart"

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/releases/tags/"):
			rel := Release{Tag: tag, Prerelease: true}
			for f := range contents {
				rel.Assets = append(rel.Assets, ReleaseAsset{Name: f, URL: server.URL + "/asset/" + f})
			}
			json.NewEncoder(w).Encode(rel)
		case strings.Contains(r.URL.Path, "/git/ref/tags/"):
			fmt.Fprint(w, `{"object":{"sha":"6e631b8","type":"commit"}}`)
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

	if err := run(context.Background(), dir, "tetrateio/releases", "agentrouter", tag, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(manifestPath(dir, "agentrouter", tag)); !os.IsNotExist(err) {
		t.Errorf("dry run wrote the manifest: %v", err)
	}
}
