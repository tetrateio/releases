package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

func boeJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func boeTestHash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// The test archives have syntactically correct shared object headers only.
// No test loads a library or retrieves a release.
func writeBOETestArchive(t *testing.T, dir, file, root string, entries map[string][]byte) Asset {
	t.Helper()
	var buf bytes.Buffer
	var writer io.WriteCloser
	var err error
	if strings.HasSuffix(file, ".xz") {
		writer, err = (xz.WriterConfig{DictCap: 1 << 16}).NewWriter(&buf)
	} else {
		writer, err = zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
	}
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(writer)
	for path, data := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: root + "/" + path, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(data)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return Asset{Name: file, Size: int64(buf.Len()), SHA256: boeTestHash(buf.Bytes())}
}

func boeTestRelease(t *testing.T, dir string, mutate func(map[string][]byte)) (Manifest, boeCatalog) {
	return boeTestReleaseWithNative(t, dir, nil, mutate)
}

func boeTestReleaseWithNative(t *testing.T, dir string, nativeMutation, mutate func(map[string][]byte)) (Manifest, boeCatalog) {
	t.Helper()
	const platform = "darwin/arm64"
	const native = "ip-restriction"
	const hostVersion = "0.15.0-dev-g3a394651506a-p1"
	const upstream = "3a394651506a9535a147a5a0d8bd0e436f685372"
	cat := boeCatalog{Format: 3, Tag: "envoy-1.40.2-boe.2", Envoy: boeRuntime{"1.40.2", "b2d89e0ae53916f28770771fbdd49c5c99c5c5a2"}}
	lib := make([]byte, 32)
	binary.LittleEndian.PutUint32(lib, 0xfeedfacf)
	binary.LittleEndian.PutUint32(lib[4:], 0x0100000c)
	binary.LittleEndian.PutUint32(lib[12:], 6)
	e := boeNative{Name: native, Version: "0.2.0-g3a394651506a-p2", Language: "rust", Build: "rust-envoy", License: "Apache-2.0", PatchLevel: 2}
	e.Upstream.Version = "0.2.0"
	e.Upstream.Commit = upstream
	e.Upstream.Path = "extensions/" + native
	e.Upstream.Repository = "https://github.com/tetratelabs/built-on-envoy"
	library := "lib" + native + ".so"
	files := map[string][]byte{"LICENSE": []byte("license"), "NOTICE": []byte("notice"), "manifest.yaml": []byte("name: " + native + "\nversion: 0.2.0\n"), library: lib, "config.schema.json": []byte("{}")}
	files["source.json"] = boeJSON(t, map[string]any{"name": e.Name, "version": e.Version, "commit": upstream, "path": e.Upstream.Path, "upstream": e.Upstream.Repository, "upstream_version": e.Upstream.Version, "patch_level": e.PatchLevel, "patches_in_order": []string{}})
	if nativeMutation != nil {
		nativeMutation(files)
	}
	var inventory []map[string]any
	for name, b := range files {
		inventory = append(inventory, map[string]any{"path": name, "size": len(b), "sha256": boeTestHash(b)})
	}
	files["manifest.json"] = boeJSON(t, map[string]any{"format": 2, "kind": "boe-extension", "name": native, "version": e.Version, "platform": platform, "library": library, "build": e.Build, "envoy": cat.Envoy, "sdk_commit": strings.Repeat("c", 40), "rust": "1.99.0", "files": inventory})
	root := native + "-" + e.Version + "-darwin-arm64"
	asset := writeBOETestArchive(t, dir, root+".tar.xz", root, files)
	asset.Platform = "darwin-arm64"
	e.Artifacts = []boeArtifact{{platform, asset.Name, asset.SHA256, asset.Size, library, boeTestHash(lib)}}
	cat.Extensions = []boeNative{e}
	h := boeHost{"composer", hostVersion, upstream, 1, cat.Envoy.Commit, platform, "coraza-waf", "coraza-waf.deferred", "schemas/coraza.json", "libcomposer.so", "released"}
	cat.Hosts = []boeHost{h}
	files = map[string][]byte{"LICENSE": []byte("license"), "NOTICE": []byte("notice"), "manifest.yaml": []byte("name: composer\nversion: " + hostVersion + "\nfilterType: [http]\n"), h.Library: lib, h.Schema: []byte("{}")}
	proof := map[string]boeProof{}
	for name, b := range files {
		proof[name] = boeProof{int64(len(b)), boeTestHash(b)}
	}
	files["host.json"] = boeJSON(t, map[string]any{"format": 1, "host": h, "files": proof})
	if mutate != nil {
		mutate(files)
	}
	composer := writeBOETestArchive(t, dir, "composer-"+hostVersion+"-darwin-arm64.tar.zst", "composer", files)
	m := Manifest{Version: cat.Tag, Assets: []Asset{asset}, ExtraFiles: []ExtraFile{{Name: boeCatalogName}, {Name: composer.Name, Size: composer.Size, SHA256: composer.SHA256}}}
	return m, cat
}

func TestBOETargetMapping(t *testing.T) {
	dir := t.TempDir()
	m, cat := boeTestRelease(t, dir, nil)
	path := filepath.Join(dir, boeCatalogName)
	if err := writeJSON(path, cat); err != nil {
		t.Fatal(err)
	}
	targets, err := boeTargets(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Name != "ip-restriction" || targets[0].SHA256 != m.Assets[0].SHA256 ||
		targets[1].Name != "coraza-waf" || targets[1].Version != cat.Hosts[0].HostVersion || targets[1].SHA256 != m.ExtraFiles[1].SHA256 ||
		targets[1].Platform != "darwin-arm64" || targets[1].EnvoyCommit != cat.Envoy.Commit {
		t.Fatalf("targets %+v", targets)
	}

	idx := Index{Product: boeProduct}
	v := IndexVersion{Version: cat.Tag, Manifest: cat.Tag + ".json", Prerelease: true, Extensions: targets}
	for range 2 {
		if err := idx.Add(v, ""); err != nil {
			t.Fatal(err)
		}
	}
	if len(idx.Versions) != 1 {
		t.Fatal("duplicate version")
	}
	v.Version = "envoy-1.40.2-boe.10"
	v.Manifest = v.Version + ".json"
	v.Extensions = slices.Clone(targets)
	v.Extensions[1].SHA256 = strings.Repeat("f", 64)
	if err := idx.Add(v, ""); err == nil || len(idx.Versions) != 1 {
		t.Fatal("conflicting bytes accepted")
	}
	v.Extensions[1] = targets[1]
	if err := idx.Add(v, ""); err != nil {
		t.Fatal(err)
	}
	if *idx.Latest.Prerelease != v.Version {
		t.Fatal("latest release not numeric")
	}

	for _, tc := range []struct {
		name   string
		change func(*boeCatalog)
	}{
		{"wrong tag", func(c *boeCatalog) { c.Tag = "envoy-1.40.2-boe.1" }},
		{"native with hosts", func(c *boeCatalog) { c.Format = 2 }},
		{"missing hosts", func(c *boeCatalog) { c.Hosts = nil }},
		{"wrong Envoy", func(c *boeCatalog) { c.Envoy.Version = "1.40.3" }},
		{"wrong SDK", func(c *boeCatalog) { c.Hosts[0].SDKCommit = strings.Repeat("f", 40) }},
		{"wrong factory", func(c *boeCatalog) { c.Hosts[0].Factory = "coraza-waf" }},
		{"unreleased child", func(c *boeCatalog) { c.Hosts[0].Status = "qualify" }},
		{"wrong platform", func(c *boeCatalog) { c.Hosts[0].Platform = "linux/amd64" }},
		{"duplicate child", func(c *boeCatalog) { c.Hosts = append(c.Hosts, c.Hosts[0]) }},
		{"wrong digest", func(c *boeCatalog) { c.Extensions[0].Artifacts[0].SHA256 = strings.Repeat("a", 64) }},
		{"wrong library", func(c *boeCatalog) { c.Extensions[0].Artifacts[0].LibrarySHA256 = strings.Repeat("b", 64) }},
		{"wrong size", func(c *boeCatalog) { c.Extensions[0].Artifacts[0].Size++ }},
		{"wrong patch", func(c *boeCatalog) { c.Extensions[0].PatchLevel++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var other boeCatalog
			if err := json.Unmarshal(boeJSON(t, cat), &other); err != nil {
				t.Fatal(err)
			}
			tc.change(&other)
			if err := writeJSON(path, other); err != nil {
				t.Fatal(err)
			}
			if _, err := boeTargets(dir, m); err == nil {
				t.Fatal("bad catalog accepted")
			}
		})
	}
	cat.Format, cat.Hosts = 2, nil
	if err := writeJSON(path, cat); err != nil {
		t.Fatal(err)
	}
	if _, err := boeTargets(dir, m); err == nil {
		t.Fatal("unlisted archive accepted")
	}
	m.ExtraFiles = m.ExtraFiles[:1]
	if targets, err := boeTargets(dir, m); err != nil || len(targets) != 1 {
		t.Fatalf("native catalog: %v", err)
	}
}

func TestBOEArchiveRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(map[string][]byte)
	}{
		{"missing host", func(f map[string][]byte) { delete(f, "host.json") }},
		{"missing schema", func(f map[string][]byte) { delete(f, "schemas/coraza.json") }},
		{"wrong library target", func(f map[string][]byte) { f["libcomposer.so"][4] ^= 1 }},
		{"inventory mismatch", func(f map[string][]byte) { f["manifest.yaml"] = []byte("name: different") }},
		{"unlisted file", func(f map[string][]byte) { f["extra"] = []byte("unlisted") }},
		{"traversal", func(f map[string][]byte) { f["../other"] = []byte("escaped") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			m, c := boeTestRelease(t, dir, tc.change)
			if err := writeJSON(filepath.Join(dir, boeCatalogName), c); err != nil {
				t.Fatal(err)
			}
			if _, err := boeTargets(dir, m); err == nil {
				t.Fatal("malformed archive accepted")
			}
		})
	}
}

// Deliberately regenerate the signed inventory after changing a file. A valid
// inventory alone cannot prove that Router will accept the package.
func TestBOENativeMetadata(t *testing.T) {
	const yaml = "name: ip-restriction\nversion: 0.2.0\n"
	for _, tc := range []struct{ name, file, data string }{
		{"name", "manifest.yaml", "name: other\nversion: 0.2.0\n"},
		{"version", "manifest.yaml", "name: ip-restriction\nversion: 1.0.0\n"},
		{"filter", "manifest.yaml", yaml + "filterType: [tcp]\n"},
		{"extra document", "manifest.yaml", yaml + "---\n" + yaml},
		{"large manifest", "manifest.yaml", yaml + strings.Repeat(" ", 64<<10)},
		{"large schema", "config.schema.json", "{}" + strings.Repeat(" ", 1<<20)},
		{"source identity", "source.json", "{}"},
		{"file as parent", "LICENSE/child", "unreachable"},
		{"control character", "invalid\nname", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			m, c := boeTestReleaseWithNative(t, d, func(files map[string][]byte) { files[tc.file] = []byte(tc.data) }, nil)
			if err := writeJSON(filepath.Join(d, boeCatalogName), c); err != nil {
				t.Fatal(err)
			}
			if _, err := boeTargets(d, m); err == nil {
				t.Fatal("invalid native package accepted")
			}
		})
	}
}

func TestBOEContainerBounds(t *testing.T) {
	d := t.TempDir()
	m, c := boeTestRelease(t, d, nil)
	native := m.Assets[0].Name
	root := strings.TrimSuffix(native, ".tar.xz")
	data, err := os.ReadFile(filepath.Join(d, native))
	if err != nil {
		t.Fatal(err)
	}
	testXZ := func(t *testing.T, b []byte, why string) {
		p := filepath.Join(t.TempDir(), native)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readBOEArchive(p, root, "manifest.json", "libip-restriction.so", "darwin/arm64"); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("expected %s, got %v", why, err)
		}
	}
	t.Run("oversized dictionary", func(t *testing.T) {
		// Request 96 MiB in the LZMA2 block header of the small archive.
		x := bytes.Clone(data)
		if !bytes.Equal(x[12:16], []byte{2, 0, 0x21, 1}) {
			t.Fatal("unexpected fixture header")
		}
		x[16] = 29
		binary.LittleEndian.PutUint32(x[20:24], crc32.ChecksumIEEE(x[12:20]))
		testXZ(t, x, "dictionary size exceeds")
	})
	t.Run("two streams", func(t *testing.T) {
		testXZ(t, append(bytes.Clone(data), data...), "trailing XZ")
	})
	r, err := xz.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{512, 1024} {
		t.Run(fmt.Sprintf("short footer %d", n), func(t *testing.T) {
			var b bytes.Buffer
			zw, err := (xz.WriterConfig{DictCap: 1 << 16}).NewWriter(&b)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := zw.Write(raw[:len(raw)-n]); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			testXZ(t, b.Bytes(), "truncated")
		})
	}
	t.Run("empty extra Zstandard frame", func(t *testing.T) {
		enc, err := zstd.NewWriter(nil, zstd.WithZeroFrames(true))
		if err != nil {
			t.Fatal(err)
		}
		frame := enc.EncodeAll(nil, nil)
		enc.Close()
		p := filepath.Join(d, m.ExtraFiles[1].Name)
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(frame); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := checkBOEComposer(p, c.Hosts[0]); err == nil || !strings.Contains(err.Error(), "trailing Zstandard") {
			t.Fatalf("unexpected result: %v", err)
		}
	})
}
