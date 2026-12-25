package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/klauspost/compress/zstd"
	"github.com/therootcompany/xz"
	"gopkg.in/yaml.v3"
)

const (
	boeMaxWindow  = 64 << 20
	boeMaxDecoded = 1 << 30
)

type boeProof struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type boeArchive struct {
	files     map[string]boeProof
	inventory []byte
	manifest  []byte
	source    []byte
}

// A second Zstandard frame may decode to zero bytes. Count the compressed
// blocks independently of decompression so the first frame must end at EOF.
func checkBOEFrame(f *os.File) error {
	meta, err := f.Stat()
	if err != nil {
		return err
	}
	r := bufio.NewReader(io.NewSectionReader(f, 0, meta.Size()))
	b, err := r.Peek(zstd.HeaderMaxSize)
	if err != nil && err != io.EOF {
		return err
	}
	var header zstd.Header
	if err := header.Decode(b); err != nil || header.Skippable || header.DictionaryID != 0 ||
		header.WindowSize > boeMaxWindow || header.SingleSegment && header.FrameContentSize > boeMaxWindow ||
		header.HasFCS && header.FrameContentSize > boeMaxDecoded {
		return errors.New("unsupported or oversized Zstandard frame")
	}
	if _, err := r.Discard(header.HeaderSize); err != nil {
		return err
	}
	for {
		var block [3]byte
		if _, err := io.ReadFull(r, block[:]); err != nil {
			return err
		}
		n := int(block[0])>>3 | int(block[1])<<5 | int(block[2])<<13
		switch (block[0] >> 1) & 3 {
		case 1: // A run-length block carries one byte.
			n = 1
		case 3:
			return errors.New("reserved Zstandard block type")
		}
		if _, err := r.Discard(n); err != nil {
			return err
		}
		if block[0]&1 != 0 {
			break
		}
	}
	if header.HasCheckSum {
		if _, err := r.Discard(4); err != nil {
			return err
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return errors.New("trailing Zstandard data")
	}
	return nil
}

// Inspect only verified bytes. Never materialize or execute a library.
// Bound both the decoder memory and the total decompressed inventory.
func readBOEArchive(filename, root, inventory, library, platform string) (boeArchive, error) {
	out := boeArchive{files: map[string]boeProof{}}
	f, err := os.Open(filename)
	if err != nil {
		return out, err
	}
	defer f.Close()
	var reader io.Reader
	var native *xz.Reader
	if strings.HasSuffix(filename, ".tar.xz") {
		native, err = xz.NewReader(f, boeMaxWindow)
		if err != nil {
			return out, err
		}
		native.Multistream(false)
		reader = native
	} else {
		if err := checkBOEFrame(f); err != nil {
			return out, err
		}
		z, err := zstd.NewReader(f, zstd.WithDecoderMaxWindow(boeMaxWindow), zstd.WithDecoderMaxMemory(boeMaxWindow), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return out, err
		}
		defer z.Close()
		reader = z
	}
	limited := &io.LimitedReader{R: reader, N: boeMaxDecoded + 1}
	tr := tar.NewReader(limited)
	seen := map[string]byte{}
	var padding int64
	for {
		before := limited.N
		h, err := tr.Next()
		if err == io.EOF {
			// archive/tar accepts a missing footer or a single zero block.
			if before-limited.N != padding+1024 || limited.N == 0 {
				return out, errors.New("truncated or excessive tar stream")
			}
			break
		}
		if err != nil {
			return out, err
		}
		if h.Format != tar.FormatUSTAR && (native == nil || h.Format != tar.FormatPAX) {
			return out, errors.New("unsupported tar format")
		}
		for k := range h.PAXRecords {
			if k != "path" {
				return out, fmt.Errorf("unsupported tar metadata %q", k)
			}
		}
		padding = (512 - h.Size%512) % 512
		name := strings.TrimSuffix(h.Name, "/")
		if len(seen) >= 8192 || seen[name] != 0 || len(name) > 512 || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") ||
			strings.IndexFunc(name, unicode.IsControl) >= 0 ||
			(name != root && !strings.HasPrefix(name, root+"/")) || h.Linkname != "" {
			return out, fmt.Errorf("invalid or duplicate archive entry %q", h.Name)
		}
		seen[name] = h.Typeflag
		if h.Typeflag == tar.TypeDir && h.Size == 0 {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Name != name || name == root || h.Size < 1 || h.Size > 512<<20 || h.Size >= limited.N {
			return out, fmt.Errorf("unexpected archive entry %q", h.Name)
		}
		name = strings.TrimPrefix(name, root+"/")
		if (name == "manifest.yaml" && h.Size > 64<<10) || (name == "config.schema.json" || name == "schemas/coraza.json") && h.Size > boeMaxMetadata {
			return out, fmt.Errorf("oversized %s", name)
		}
		if name == inventory || name == "manifest.yaml" || name == "source.json" {
			if h.Size > boeMaxMetadata {
				return out, fmt.Errorf("oversized %s", name)
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				return out, err
			}
			if name == inventory {
				out.inventory = data
				continue
			}
			if name == "source.json" {
				out.source = data
			} else {
				out.manifest = data
			}
			out.files[name] = boeProof{int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data))}
			continue
		}
		pluginFile := root == "composer" && strings.HasPrefix(name, "plugins/")
		if pluginFile && !strings.HasSuffix(name, "/plugin.so") {
			proof, err := readBOEChildMetadata(tr, name, h.Size)
			if err != nil {
				return out, err
			}
			out.files[name] = proof
			continue
		}
		hash := sha256.New()
		if name == library || pluginFile {
			var prefix [32]byte
			if _, err := io.ReadFull(io.TeeReader(tr, hash), prefix[:]); err != nil || !boeLibraryPlatform(prefix[:], platform) {
				return out, fmt.Errorf("%s is not a library for %s", name, platform)
			}
		}
		if _, err := io.Copy(hash, tr); err != nil {
			return out, err
		}
		out.files[name] = boeProof{h.Size, hex.EncodeToString(hash.Sum(nil))}
	}
	if n, err := io.Copy(io.Discard, limited); err != nil || n != 0 || limited.N == 0 {
		return out, errors.New("invalid or trailing archive content")
	}
	if native != nil && native.Reset(nil) != io.EOF {
		return out, errors.New("trailing XZ stream")
	}
	for entry := range seen {
		for parent := path.Dir(entry); parent != "." && parent != root; parent = path.Dir(parent) {
			if seen[parent] == tar.TypeReg {
				return out, fmt.Errorf("archive file %q is also a directory", parent)
			}
		}
	}
	for _, name := range []string{"LICENSE", "NOTICE", "manifest.yaml", library} {
		if _, ok := out.files[name]; !ok {
			return out, fmt.Errorf("missing %s", name)
		}
	}
	return out, nil
}

// Check the shared library's own header as well as the producer metadata.
func boeLibraryPlatform(b []byte, platform string) bool {
	order := binary.LittleEndian
	switch platform {
	case "darwin/arm64":
		return order.Uint32(b) == macho.Magic64 && macho.Cpu(order.Uint32(b[4:])) == macho.CpuArm64 && macho.Type(order.Uint32(b[12:])) == macho.TypeDylib
	case "linux/amd64", "linux/arm64":
		want := elf.EM_X86_64
		if platform == "linux/arm64" {
			want = elf.EM_AARCH64
		}
		return string(b[:4]) == elf.ELFMAG && elf.Class(b[4]) == elf.ELFCLASS64 && elf.Data(b[5]) == elf.ELFDATA2LSB &&
			elf.Type(order.Uint16(b[16:])) == elf.ET_DYN && elf.Machine(order.Uint16(b[18:])) == want
	}
	return false
}

func checkBOENative(work string, envoy boeRuntime, e boeNative, a boeArtifact) error {
	got, err := readBOEArchive(filepath.Join(work, a.File), strings.TrimSuffix(a.File, ".tar.xz"), "manifest.json", a.Library, a.Platform)
	if err != nil {
		return err
	}
	var m struct {
		Format   int        `json:"format"`
		Kind     string     `json:"kind"`
		Name     string     `json:"name"`
		Version  string     `json:"version"`
		Platform string     `json:"platform"`
		Library  string     `json:"library"`
		Build    string     `json:"build"`
		Envoy    boeRuntime `json:"envoy"`
		SDK      string     `json:"sdk_commit"`
		Rust     string     `json:"rust"`
		Files    []struct {
			Path   string `json:"path"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(got.inventory, &m, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if m.Format != 2 || m.Kind != "boe-extension" || m.Name != e.Name || m.Version != e.Version || m.Platform != a.Platform ||
		m.Library != a.Library || m.Envoy != envoy || m.Build != e.Build || !boeSHA1.MatchString(m.SDK) || m.Rust == "" ||
		got.files[a.Library].SHA256 != a.LibrarySHA256 || got.files["source.json"].Bytes == 0 || got.files["config.schema.json"].Bytes == 0 {
		return errors.New("native manifest or library mismatch")
	}
	var ext struct {
		Name    string   `yaml:"name"`
		Version string   `yaml:"version"`
		Filters []string `yaml:"filterType"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(got.manifest))
	if dec.Decode(&ext) != nil || dec.Decode(new(any)) != io.EOF || ext.Name != e.Name || ext.Version != e.Upstream.Version ||
		ext.Filters != nil && !slices.Equal(ext.Filters, []string{"http"}) {
		return errors.New("native manifest.yaml must describe the upstream HTTP extension")
	}
	var source struct {
		Name            string   `json:"name"`
		Version         string   `json:"version"`
		Commit          string   `json:"commit"`
		Path            string   `json:"path"`
		Upstream        string   `json:"upstream"`
		UpstreamVersion string   `json:"upstream_version"`
		PatchLevel      int      `json:"patch_level"`
		Patches         []string `json:"patches_in_order"`
	}
	if json.Unmarshal(got.source, &source, json.RejectUnknownMembers(true)) != nil || source.Name != e.Name || source.Version != e.Version ||
		source.Commit != e.Upstream.Commit || source.Path != e.Upstream.Path || source.Upstream != e.Upstream.Repository ||
		source.UpstreamVersion != e.Upstream.Version || source.PatchLevel != e.PatchLevel || len(source.Patches) != len(e.Patches) {
		return errors.New("native source.json disagrees with catalog")
	}
	for i, p := range e.Patches {
		if source.Patches[i] != path.Base(p.File) || !boeSHA256.MatchString(p.SHA256) || got.files["patches/"+path.Base(p.File)].SHA256 != p.SHA256 {
			return fmt.Errorf("patch digest mismatch for %s", p.File)
		}
	}
	for _, f := range m.Files {
		if p, ok := got.files[f.Path]; !ok || p != (boeProof{f.Size, f.SHA256}) {
			return fmt.Errorf("wrong native manifest entry %q", f.Path)
		}
		delete(got.files, f.Path)
	}
	if len(got.files) > 0 {
		return errors.New("unlisted native archive files")
	}
	return nil
}

func checkBOEComposer(path string, h boeHost) error {
	got, err := readBOEArchive(path, h.Host, "host.json", h.Library, h.Platform)
	if err != nil {
		return err
	}
	var m struct {
		Format int                 `json:"format"`
		Host   boeHost             `json:"host"`
		Files  map[string]boeProof `json:"files"`
	}
	if err := json.Unmarshal(got.inventory, &m, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	manifest := fmt.Sprintf("name: %s\nversion: %s\nfilterType: [http]\n", h.Host, h.HostVersion)
	if m.Format != 1 || m.Host != h || !maps.Equal(m.Files, got.files) || !bytes.Equal(got.manifest, []byte(manifest)) ||
		got.files[h.Schema].Bytes == 0 || got.files[h.Schema].Bytes > boeMaxMetadata {
		return errors.New("Composer host, manifest, inventory or schema mismatch")
	}
	return nil
}
