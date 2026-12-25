package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

const splitEnvoyCommit = "b2d89e0ae53916f28770771fbdd49c5c99c5c5a2"

// The publisher reviews the complete set. A new plugin or an activation
// changes this contract even when the archive filename stays the same.
var boePlugins = []string{
	"anthropic-messages-decoder", "azure-content-safety", "bedrock-guardrails",
	"cedar-auth", "chat-completions-decoder", "cluster-router", "coraza-waf",
	"dynamic-fault-injection", "file-server", "jwe-decrypt", "llm-proxy",
	"opa", "openapi-validator", "openfga", "saml", "token-exchange",
}

type boeChild struct {
	Name            string `json:"name"`
	Status          string `json:"status"`
	Plugin          string `json:"plugin"`
	Schema          string `json:"schema"`
	Manifest        string `json:"manifest"`
	Factory         string `json:"factory,omitempty"`
	DeferredFactory string `json:"deferredFactory,omitempty"`
}

type boeSplitHost struct {
	Host           string     `json:"host"`
	HostVersion    string     `json:"hostVersion"`
	UpstreamCommit string     `json:"upstreamCommit"`
	PatchLevel     int        `json:"patchLevel"`
	SDKCommit      string     `json:"sdkCommit"`
	Platform       string     `json:"platform"`
	Library        string     `json:"library"`
	Manifest       string     `json:"manifest"`
	Children       []boeChild `json:"children"`
}

type boeBundleArchive struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type boeBundle struct {
	boeSplitHost
	Archive boeBundleArchive `json:"archive"`
	Status  string           `json:"status"`
}

// Decode the version-specific row strictly. Native rows have the same
// contract for all formats.
func decodeBOECatalog(b []byte) (boeCatalog, []boeBundle, error) {
	var kind struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(b, &kind); err != nil {
		return boeCatalog{}, nil, err
	}
	if kind.Format == 4 {
		var c boeRelease[boeBundle]
		if err := json.Unmarshal(b, &c, json.RejectUnknownMembers(true)); err != nil {
			return boeCatalog{}, nil, err
		}
		if len(c.Hosts) != 1 {
			return boeCatalog{}, nil, errors.New("format 4 requires one reviewed Composer host")
		}
		return boeCatalog{Format: c.Format, Tag: c.Tag, Envoy: c.Envoy, Extensions: c.Extensions}, c.Hosts, nil
	}
	var c boeCatalog
	if err := json.Unmarshal(b, &c, json.RejectUnknownMembers(true)); err != nil {
		return boeCatalog{}, nil, err
	}
	if (c.Format != 2 || c.Hosts != nil) && (c.Format != 3 || len(c.Hosts) == 0) {
		return boeCatalog{}, nil, errors.New("unexpected BoE catalog format")
	}
	return c, nil, nil
}

func expectedBOEChild(name string) boeChild {
	dir := "plugins/" + name + "/"
	x := boeChild{Name: name, Status: "enabled", Factory: name, DeferredFactory: name + ".deferred", Plugin: dir + "plugin.so", Manifest: dir + "manifest.yaml", Schema: dir + "config.schema.json"}
	if name == "token-exchange" {
		x.Status, x.Factory, x.DeferredFactory = "disabled", "", ""
	}
	return x
}

// checkSplit verifies all children, including disabled rows, before producing
// any lookup hints. The host and all enabled rows share one release asset.
func (b boeBundle) checkSplit(work string, envoy boeRuntime, asset Asset) ([]string, error) {
	if envoy.Version != "1.40.2" || envoy.Commit != splitEnvoyCommit ||
		b.Host != "composer" || b.Status != "released" || b.HostVersion != "0.15.0-dev-g3a394651506a-p5" || b.UpstreamCommit != "3a394651506a9535a147a5a0d8bd0e436f685372" || b.PatchLevel != 5 || b.SDKCommit != envoy.Commit ||
		b.Platform != "darwin/arm64" || b.Library != "libcomposer.so" || b.Manifest != "manifest.yaml" || len(b.Children) != len(boePlugins) {
		return nil, errors.New("unexpected split Composer build or child inventory")
	}
	file := "composer-" + b.HostVersion + "-darwin-arm64.tar.zst"
	if b.Archive.File != file || asset.Name != file || asset.Size <= 0 || asset.Size != b.Archive.Size || !boeSHA256.MatchString(asset.SHA256) || asset.SHA256 != b.Archive.SHA256 {
		return nil, errors.New("split host archive differs from the signed release")
	}
	var names []string
	limits := map[string]int64{
		b.Library: 32 << 20, b.Manifest: 64 << 10, "LICENSE": boeMaxMetadata, "NOTICE": boeMaxMetadata,
		"source.json": boeMaxMetadata, "upstream/go.mod": boeMaxMetadata,
		"upstream/go.sum": boeMaxMetadata, "upstream/manifest.yaml": 64 << 10,
	}
	for i, name := range boePlugins {
		child := b.Children[i]
		if child != expectedBOEChild(name) {
			return nil, fmt.Errorf("unexpected Composer child record for %s", name)
		}
		limits[child.Plugin], limits[child.Manifest], limits[child.Schema] = 128<<20, 64<<10, boeMaxMetadata
		if child.Status == "enabled" {
			names = append(names, name)
		}
	}
	a, err := readBOEArchive(filepath.Join(work, file), b.Host, "host.json", b.Library, b.Platform)
	if err != nil {
		return nil, err
	}
	var m struct {
		Format int                 `json:"format"`
		Host   boeSplitHost        `json:"host"`
		Files  map[string]boeProof `json:"files"`
	}
	if err := json.Unmarshal(a.inventory, &m, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if m.Format != 2 || !reflect.DeepEqual(m.Host, b.boeSplitHost) || !maps.Equal(a.files, m.Files) {
		return nil, errors.New("split Composer inventory differs from the signed catalog or files")
	}
	if string(a.manifest) != "name: composer\nversion: "+b.HostVersion+"\nfilterType: [http]\n" {
		return nil, errors.New("unexpected split Composer manifest")
	}
	digests := map[string]bool{}
	for name, proof := range a.files {
		limit, known := limits[name]
		if !known {
			switch {
			case strings.HasPrefix(name, "patches/") && strings.HasSuffix(name, ".patch"):
				limit = boeMaxMetadata
			case strings.HasPrefix(name, "third_party/") && !strings.HasSuffix(name, ".so"):
				limit = boeMaxMetadata
			default:
				return nil, fmt.Errorf("unlisted Composer member %s", name)
			}
		}
		if proof.Bytes < 1 || proof.Bytes > limit {
			return nil, fmt.Errorf("invalid size of Composer member %s", name)
		}
		delete(limits, name)
		if strings.HasSuffix(name, ".so") {
			if digests[proof.SHA256] {
				return nil, errors.New("two Composer libraries have identical bytes")
			}
			digests[proof.SHA256] = true
		}
	}
	for name := range limits {
		return nil, fmt.Errorf("missing Composer member %s", name)
	}
	if err := b.checkSource(a, envoy); err != nil {
		return nil, err
	}
	return names, nil
}

func boeDirectory(name string) string {
	switch name {
	case "anthropic-messages-decoder":
		return "anthropic-decoder"
	case "cedar-auth":
		return "cedar"
	case "coraza-waf":
		return "waf"
	}
	return name
}

func boeSchemaID(name string) string {
	const base = "https://github.com/tetratelabs/built-on-envoy/extensions/"
	suffix := boeDirectory(name) + "/config.schema.json"
	switch name {
	case "cluster-router":
		return base + suffix
	case "dynamic-fault-injection":
		return suffix
	}
	return base + "composer/" + suffix
}

type boeBuildEnvoy struct {
	boeRuntime
	From     string `json:"from"`
	Glibc    string `json:"glibc_ceiling"`
	MacOS    string `json:"macos_minos_ceiling"`
	Archives map[string]struct {
		SHA256       string `json:"sha256"`
		BinarySHA256 string `json:"binary_sha256"`
		URL          string `json:"url"`
	} `json:"archives"`
}

// Cross-check the producer's source record against the release and the
// actual files. Never infer a child's entry point from an archive path.
func (b boeBundle) checkSource(a boeArchive, envoy boeRuntime) error {
	type patch struct {
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
	}
	var s struct {
		Repository    string            `json:"repository"`
		Commit        string            `json:"commit"`
		ArchiveSHA256 string            `json:"archiveSHA256"`
		Layout        string            `json:"layout"`
		Entry         string            `json:"entry"`
		Go            string            `json:"go"`
		Envoy         boeBuildEnvoy     `json:"envoy"`
		Xcode         string            `json:"xcode"`
		SDK           string            `json:"sdk"`
		SDKSum        string            `json:"sdkSum"`
		SDKPatch      patch             `json:"sdkPatch"`
		Patches       []patch           `json:"patches"`
		Entrypoints   map[string]string `json:"pluginEntrypoints"`
	}
	if err := json.Unmarshal(a.source, &s, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if s.Repository != "https://github.com/tetratelabs/built-on-envoy" || s.Commit != b.UpstreamCommit ||
		s.ArchiveSHA256 != "eeab391891abaa05264cae7fc6e37794327613428c9f7216bef690410b8cf37c" ||
		s.Layout != "split" || s.Entry != "./verified-loader" || s.Go != "go1.27.4" ||
		s.Envoy.boeRuntime != envoy || s.Xcode != "26.5 (17F42)" || s.SDK != "v0.0.0-20261027011328-b2d89e0ae539" ||
		s.SDKSum != "h1:+A5tiEhkphWThmTWkIjXluwZB+tE6X4/D0ZkjZzn8rY=" ||
		s.SDKPatch.File != "patches/envoy-go-sdk/0002-use-opaque-handles-and-pin-abi-strings.patch" ||
		len(s.Patches) == 0 || len(s.Entrypoints) != len(b.Children) {
		return errors.New("unexpected split Composer source")
	}
	for _, c := range b.Children {
		directory := boeDirectory(c.Name)
		if s.Entrypoints[c.Name] != "./"+directory+"/standalone" {
			return fmt.Errorf("unexpected entry point for %s", c.Name)
		}
	}
	seen := map[string]bool{}
	for _, p := range append(s.Patches, s.SDKPatch) {
		if seen[p.File] || !strings.HasPrefix(p.File, "patches/") || !strings.HasSuffix(p.File, ".patch") ||
			!boeSHA256.MatchString(p.SHA256) || a.files[p.File].SHA256 != p.SHA256 {
			return fmt.Errorf("invalid Composer patch %q", p.File)
		}
		seen[p.File] = true
	}
	for name := range a.files {
		if strings.HasPrefix(name, "patches/") && !seen[name] {
			return fmt.Errorf("unlisted Composer patch %q", name)
		}
	}
	return nil
}

// readBOEChildMetadata bounds the only child data held in memory. A plugin
// binary is streamed through the same platform and digest checks as the host.
func readBOEChildMetadata(r io.Reader, name string, size int64) (boeProof, error) {
	parts := strings.Split(name, "/")
	if len(parts) != 3 || size < 1 || size > boeMaxMetadata || parts[2] == "manifest.yaml" && size > 64<<10 {
		return boeProof{}, fmt.Errorf("invalid plugin metadata %s", name)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return boeProof{}, err
	}
	switch parts[2] {
	case "manifest.yaml":
		var id struct {
			Name   string `yaml:"name"`
			Parent string `yaml:"parent"`
			Type   string `yaml:"type"`
		}
		d := yaml.NewDecoder(bytes.NewReader(data))
		if d.Decode(&id) != nil || d.Decode(new(any)) != io.EOF || id.Name != parts[1] || id.Parent != "composer" || id.Type != "go" {
			return boeProof{}, fmt.Errorf("manifest mismatch for %s", parts[1])
		}
	case "config.schema.json":
		var schema struct {
			Type  string `json:"type"`
			ID    string `json:"$id"`
			Draft string `json:"$schema"`
		}
		if json.Unmarshal(data, &schema) != nil || schema.Type != "object" || schema.ID != boeSchemaID(parts[1]) || schema.Draft != "https://json-schema.org/draft/2020-12/schema" {
			return boeProof{}, fmt.Errorf("invalid schema for %s", parts[1])
		}
	default:
		return boeProof{}, fmt.Errorf("unexpected plugin file %s", name)
	}
	return boeProof{size, fmt.Sprintf("%x", sha256.Sum256(data))}, nil
}
