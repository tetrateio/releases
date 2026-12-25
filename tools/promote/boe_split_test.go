package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Each archive in these tests is written once with actual digests. The 32-byte
// library stand-ins exercise header checks only. They cannot load into Envoy.
func splitFixture(t *testing.T, change func(*boeBundle, map[string][]byte)) (string, Manifest) {
	t.Helper()
	dir := t.TempDir()
	m, old := boeTestRelease(t, dir, nil)
	host := boeBundle{boeSplitHost: boeSplitHost{
		Host: "composer", HostVersion: "0.15.0-dev-g3a394651506a-p5", UpstreamCommit: "3a394651506a9535a147a5a0d8bd0e436f685372",
		PatchLevel: 5, SDKCommit: old.Envoy.Commit, Platform: "darwin/arm64", Library: "libcomposer.so", Manifest: "manifest.yaml",
	}, Status: "released"}
	lib := make([]byte, 32)
	binary.LittleEndian.PutUint32(lib, 0xfeedfacf)
	binary.LittleEndian.PutUint32(lib[4:], 0x0100000c)
	binary.LittleEndian.PutUint32(lib[12:], 6)
	files := map[string][]byte{
		"LICENSE": []byte("license"), "NOTICE": []byte("notice"),
		"upstream/go.mod": []byte("module composer"), "upstream/go.sum": []byte("hash"), "upstream/manifest.yaml": []byte("name: composer\n"),
		host.Manifest: []byte("name: composer\nversion: " + host.HostVersion + "\nfilterType: [http]\n"), host.Library: lib,
	}
	for i, name := range strings.Fields("anthropic-messages-decoder azure-content-safety bedrock-guardrails cedar-auth chat-completions-decoder cluster-router coraza-waf dynamic-fault-injection file-server jwe-decrypt llm-proxy opa openapi-validator openfga saml token-exchange") {
		dir := "plugins/" + name + "/"
		child := boeChild{Name: name, Status: "enabled", Plugin: dir + "plugin.so", Schema: dir + "config.schema.json", Manifest: dir + "manifest.yaml", Factory: name, DeferredFactory: name + ".deferred"}
		if name == "token-exchange" {
			child.Status = "disabled"
			child.Factory = ""
			child.DeferredFactory = ""
		}
		host.Children = append(host.Children, child)
		files[child.Plugin] = append(slices.Clone(lib), byte(i))
		files[child.Schema] = boeJSON(t, map[string]string{"type": "object", "$id": boeSchemaID(name), "$schema": "https://json-schema.org/draft/2020-12/schema"})
		files[child.Manifest] = []byte("name: " + name + "\nparent: composer\ntype: go\n")
	}
	entries := map[string]string{}
	for _, c := range host.Children {
		entries[c.Name] = "./" + c.Name + "/standalone"
	}
	entries["anthropic-messages-decoder"] = "./anthropic-decoder/standalone"
	entries["cedar-auth"] = "./cedar/standalone"
	entries["coraza-waf"] = "./waf/standalone"
	patch := func(file string) map[string]string {
		files[file] = []byte("Test patch for " + file)
		return map[string]string{"file": file, "sha256": boeTestHash(files[file])}
	}
	files["source.json"] = boeJSON(t, map[string]any{
		"repository": "https://github.com/tetratelabs/built-on-envoy", "commit": host.UpstreamCommit,
		"archiveSHA256": "eeab391891abaa05264cae7fc6e37794327613428c9f7216bef690410b8cf37c",
		"layout":        "split", "entry": "./verified-loader", "go": "go1.27.4", "xcode": "26.5 (17F42)", "envoy": old.Envoy,
		"sdk": "v0.0.0-20261027011328-b2d89e0ae539", "sdkSum": "h1:+A5tiEhkphWThmTWkIjXluwZB+tE6X4/D0ZkjZzn8rY=",
		"sdkPatch": patch("patches/envoy-go-sdk/0002-use-opaque-handles-and-pin-abi-strings.patch"),
		"patches":  []any{patch("patches/composer/test.patch")}, "pluginEntrypoints": entries,
	})
	if change != nil {
		change(&host, files)
	}
	proofs := map[string]boeProof{}
	for file, data := range files {
		proofs[file] = boeProof{int64(len(data)), boeTestHash(data)}
	}
	if files["host.json"] == nil {
		files["host.json"] = boeJSON(t, map[string]any{"format": 2, "host": host.boeSplitHost, "files": proofs})
	}
	file := "composer-" + host.HostVersion + "-darwin-arm64.tar.zst"
	archive := writeBOETestArchive(t, dir, file, "composer", files)
	host.Archive = boeBundleArchive{File: file, Size: archive.Size, SHA256: archive.SHA256}
	m.ExtraFiles[1] = ExtraFile{Name: file, SHA256: archive.SHA256, Size: archive.Size}
	m.Version = "envoy-1.40.2-boe.3"
	cat := boeRelease[boeBundle]{Format: 4, Envoy: old.Envoy, Tag: m.Version, Extensions: old.Extensions, Hosts: []boeBundle{host}}
	if err := os.WriteFile(filepath.Join(dir, boeCatalogName), boeJSON(t, cat), 0600); err != nil {
		t.Fatal(err)
	}
	return dir, m
}

func TestBOEOneArchiveManyChildren(t *testing.T) {
	d, m := splitFixture(t, nil)
	targets, err := boeTargets(d, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 16 || targets[0].Name != "ip-restriction" {
		t.Fatalf("got %d targets, want native and 15 enabled", len(targets))
	}
	for _, x := range targets[1:] {
		if x.Archive != m.ExtraFiles[1].Name || x.SHA256 != m.ExtraFiles[1].SHA256 || x.Name == "token-exchange" || x.Version != "0.15.0-dev-g3a394651506a-p5" {
			t.Fatalf("unexpected target %v", x)
		}
	}
	if err := checkBOETargets(nil, IndexVersion{Version: m.Version, Extensions: targets}); err != nil {
		t.Fatal(err)
	}
	bad := m
	bad.ExtraFiles = append(slices.Clone(m.ExtraFiles), m.ExtraFiles[1])
	if _, err := boeTargets(d, bad); err == nil {
		t.Fatal("accepted duplicate archive")
	}
	m.ExtraFiles[1].Size++
	if _, err := boeTargets(d, m); err == nil {
		t.Fatal("accepted wrong archive size")
	}
}

func TestBOESplitRefusals(t *testing.T) {
	for scenario, change := range map[string]func(*boeBundle, map[string][]byte){
		"wrong schema ID": func(b *boeBundle, f map[string][]byte) { f[b.Children[0].Schema] = f[b.Children[1].Schema] },
		"wrong child type": func(b *boeBundle, f map[string][]byte) {
			k := b.Children[0].Manifest
			f[k] = bytes.ReplaceAll(f[k], []byte("type: go"), []byte("type: wasm"))
		},
		"unknown member":   func(_ *boeBundle, f map[string][]byte) { f["other/build-metadata.txt"] = []byte("extra") },
		"oversized notice": func(_ *boeBundle, f map[string][]byte) { f["NOTICE"] = bytes.Repeat([]byte("n"), (1<<20)+1) },
		"unknown source input": func(_ *boeBundle, f map[string][]byte) {
			f["source.json"] = append([]byte(`{"extra":1,`), f["source.json"][1:]...)
		},
		"source drift": func(_ *boeBundle, f map[string][]byte) {
			f["source.json"] = bytes.ReplaceAll(f["source.json"], []byte("go1.27.4"), []byte("go1.27.3"))
		},
		"unattested patch": func(_ *boeBundle, f map[string][]byte) { f["patches/composer/extra.patch"] = []byte("extra") },
		"changed patch":    func(_ *boeBundle, f map[string][]byte) { f["patches/composer/test.patch"] = []byte("changed") },
		"wrong entrypoint": func(_ *boeBundle, f map[string][]byte) {
			f["source.json"] = bytes.ReplaceAll(f["source.json"], []byte("./cedar/standalone"), []byte("./waf/standalone"))
		},
		"empty schema":              func(b *boeBundle, f map[string][]byte) { f[b.Children[15].Schema] = nil },
		"wrong SDK":                 func(b *boeBundle, _ map[string][]byte) { b.SDKCommit = strings.Repeat("a", 40) },
		"candidate":                 func(b *boeBundle, _ map[string][]byte) { b.Status = "candidate" },
		"missing child":             func(b *boeBundle, _ map[string][]byte) { b.Children = b.Children[:15] },
		"duplicate child":           func(b *boeBundle, _ map[string][]byte) { b.Children[0] = b.Children[1] },
		"disabled entry enabled":    func(b *boeBundle, _ map[string][]byte) { b.Children[15].Status = "enabled" },
		"disabled factory":          func(b *boeBundle, _ map[string][]byte) { b.Children[15].Factory = "token-exchange" },
		"aliased deferred":          func(b *boeBundle, _ map[string][]byte) { b.Children[1].DeferredFactory = "opa.deferred" },
		"missing schema":            func(b *boeBundle, f map[string][]byte) { delete(f, b.Children[6].Schema) },
		"wrong manifest":            func(b *boeBundle, f map[string][]byte) { f[b.Children[0].Manifest] = f[b.Children[1].Manifest] },
		"bad schema":                func(b *boeBundle, f map[string][]byte) { f[b.Children[2].Schema] = []byte("{") },
		"wrong plugin architecture": func(b *boeBundle, f map[string][]byte) { f[b.Children[13].Plugin][4] = 1 },
		"missing disabled bytes":    func(b *boeBundle, f map[string][]byte) { delete(f, b.Children[15].Plugin) },
		"two names one plugin":      func(b *boeBundle, f map[string][]byte) { f[b.Children[4].Plugin] = f[b.Children[6].Plugin] },
		"extra plugin":              func(b *boeBundle, f map[string][]byte) { f["plugins/unknown/plugin.so"] = f[b.Children[0].Plugin] },
		"missing provenance":        func(_ *boeBundle, f map[string][]byte) { delete(f, "source.json") },
		"inventory":                 func(_ *boeBundle, f map[string][]byte) { f["host.json"] = []byte(`{"format":2}`) },
	} {
		t.Run(scenario, func(t *testing.T) {
			d, m := splitFixture(t, change)
			if _, err := boeTargets(d, m); err == nil {
				t.Fatal("accepted invalid bundle")
			}
		})
	}
}

func TestBOESplitExistingNativeConflict(t *testing.T) {
	d, m := splitFixture(t, nil)
	targets, err := boeTargets(d, m)
	if err != nil {
		t.Fatal(err)
	}
	previous := IndexVersion{Version: "envoy-1.40.2-boe.2", Extensions: slices.Clone(targets[:1])}
	current := IndexVersion{Version: m.Version, Extensions: targets}
	if err := checkBOETargets([]IndexVersion{previous}, current); err != nil {
		t.Fatal(err)
	}
	previous.Extensions[0].SHA256 = fmt.Sprintf("%064x", 7)
	if err := checkBOETargets([]IndexVersion{previous}, current); err == nil {
		t.Fatal("replaced immutable native bytes")
	}
}
