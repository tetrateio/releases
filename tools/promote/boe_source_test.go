package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBOESourceIdentity(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	p := ps.Products[boeProduct]
	if err := checkBOEProduct("tetrateio/releases", p); err != nil {
		t.Fatal(err)
	}
	if checkBOEProduct("another/releases", p) == nil {
		t.Fatal("alternative destination accepted")
	}
	const tag = "envoy-1.40.2-boe.1"
	const tagSHA = "21af44429e2076c009f52dc6011fb77e8bfc6904"
	const commit = "c8d4016dbabc0ea28a502a06e61739364e9d0259"
	for _, tc := range []struct{ name, old, new string }{
		{"valid", "", ""},
		{"renamed repository", "tetrateio/router-boe", "another/router-boe"},
		{"reused name", "1463959214", "12345"},
		{"wrong ref", "refs/tags/" + tag, "refs/tags/other"},
		{"lightweight", `"type":"tag"`, `"type":"commit"`},
		{"unverified", `"verified":true`, `"verified":false`},
		{"wrong annotation", `"tag":"` + tag, `"tag":"different`},
		{"malformed commit", commit, "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("unexpected write")
					http.Error(w, "write", 400)
					return
				}
				var data string
				switch r.URL.Path {
				case "/repos/tetrateio/router-boe":
					data = `{"full_name":"tetrateio/router-boe","id":1463959214}`
				case "/repos/tetrateio/router-boe/git/ref/tags/" + tag:
					data = fmt.Sprintf(`{"ref":"refs/tags/%s","object":{"type":"tag","sha":"%s"}}`, tag, tagSHA)
				case "/repos/tetrateio/router-boe/git/tags/" + tagSHA:
					data = fmt.Sprintf(`{"tag":"%s","sha":"%s","verification":{"verified":true,"reason":"valid"},"object":{"type":"commit","sha":"%s"}}`, tag, tagSHA, commit)
				default:
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, strings.ReplaceAll(data, tc.old, tc.new))
			}))
			defer srv.Close()
			gh := GitHub{API: srv.URL, HTTP: srv.Client()}
			got, err := gh.boeSourceCommit(context.Background(), p, tag)
			if tc.name == "valid" {
				if err != nil || got != commit {
					t.Fatalf("got %q, %v", got, err)
				}
			} else if err == nil {
				t.Fatalf("accepted %s", tc.name)
			}
		})
	}
}

func TestBOERepositoryCertificate(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := asn1.Marshal("1463959214")
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}, Value: encoded}}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "bundle.json")
	if err := writeJSON(file, map[string]any{"verificationMaterial": map[string]any{"certificate": map[string]any{"rawBytes": der}}}); err != nil {
		t.Fatal(err)
	}
	if err := checkBOERepositoryID(file, "1463959214"); err != nil {
		t.Fatal(err)
	}
	if err := checkBOERepositoryID(file, "12345"); err == nil {
		t.Fatal("different repository ID accepted")
	}
}

func TestBOEExactSet(t *testing.T) {
	names := []string{"extensions.json", "extensions.json.sigstore.json"}
	sum := "sha256:" + strings.Repeat("a", 64)
	assets := []ReleaseAsset{{Name: names[0], ID: 1, Size: 30, Digest: sum}, {Name: names[1], ID: 2, Size: 60, Digest: sum}}
	src := Release{Assets: assets, Prerelease: true, PublishedAt: time.Now()}
	if err := checkBOEAssets(names, src); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Release)
	}{
		{"stable", func(s *Release) { s.Prerelease = false }},
		{"missing bundle", func(s *Release) { s.Assets = s.Assets[:1] }},
		{"extra", func(s *Release) { s.Assets = append(s.Assets, ReleaseAsset{ID: 3, Name: "extra"}) }},
		{"duplicate name", func(s *Release) { s.Assets[1].Name = names[0] }},
		{"duplicate id", func(s *Release) { s.Assets[1].ID = 1 }},
		{"oversized bundle", func(s *Release) { s.Assets[1].Size = 65537 }},
		{"bad digest", func(s *Release) { s.Assets[1].Digest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := src
			r.Assets = slices.Clone(src.Assets)
			tc.change(&r)
			if err := checkBOEAssets(names, r); err == nil {
				t.Fatal("invalid asset set accepted")
			}
		})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(path, []byte("aa  a\naa *a\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readChecksums(path); err == nil {
		t.Fatal("duplicate checksum accepted")
	}
}

func TestBOEImmutableManifestAndIndex(t *testing.T) {
	const tag = "envoy-1.40.2-boe.1"
	dir := t.TempDir()
	data, err := os.ReadFile("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "products.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	// The manifest must stop the operation before any GitHub read.
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "cosign"), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(manifestPath(dir, boeProduct, tag), Manifest{Product: boeProduct, Version: tag}); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), dir, "tetrateio/releases", boeProduct, tag, true); err == nil || !strings.Contains(err.Error(), "already promoted") {
		t.Fatalf("got %v", err)
	}
	path := indexPath(dir, boeProduct)
	item := IndexVersion{Version: tag, Prerelease: true, Manifest: tag + ".json", PublishedAt: time.Now(), Extensions: []ExtensionTarget{{Name: "test"}}}
	idx := Index{Product: boeProduct, SchemaVersion: 1, Versions: []IndexVersion{item}}
	if err := writeJSON(path, idx); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIndex(path, boeProduct); err != nil {
		t.Fatal(err)
	}
	idx.Versions = append(idx.Versions, item)
	if err := writeJSON(path, idx); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIndex(path, boeProduct); err == nil {
		t.Fatal("duplicate index entry accepted")
	}
}

func TestBOEChecksumGrammar(t *testing.T) {
	p := filepath.Join(t.TempDir(), "checksums.txt")
	sha := strings.Repeat("a", 64)
	line := sha + "  extensions.json"
	for _, tc := range []struct {
		line string
		ok   bool
	}{
		{line, true}, {line + "\n", true}, {line + "\n\n", false}, {" " + line, false},
		{sha + " *extensions.json", false}, {sha + "   extensions.json", false},
		{sha + "\textensions.json", false}, {line + "\r\n", false}, {line + "\n" + line, false},
	} {
		if err := os.WriteFile(p, []byte(tc.line), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readBOEChecksums(p); (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.line, err)
		}
	}
}
