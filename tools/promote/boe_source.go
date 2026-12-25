package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	boeProduct     = "router-boe"
	boeSource      = "tetrateio/" + boeProduct
	boeCatalogName = "extensions.json"
	boeMaxMetadata = 1 << 20
)

var (
	boeSHA1   = regexp.MustCompile("^[a-f0-9]{40}$")
	boeSHA256 = regexp.MustCompile("^[a-f0-9]{64}$")
)

// BoE consumers require exactly two spaces and at most one final newline.
func readBOEChecksums(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || !boeSHA256.MatchString(hash) || name == "" || strings.ContainsAny(name, " *\t\r") {
			return nil, errors.New("malformed BoE checksums.txt line")
		}
		if _, exists := sums[name]; exists {
			return nil, fmt.Errorf("checksums.txt: duplicate checksum for %s", name)
		}
		sums[name] = hash
	}
	return sums, nil
}

func checkBOEProduct(repo string, p Product) error {
	if repo != "tetrateio/releases" || p.Source != boeSource || p.TagPrefix != boeProduct+"/" ||
		p.RepositoryID == "" || !p.StrictPlatforms || len(p.Platforms) == 0 || p.Packages != nil ||
		p.Checksums != "checksums.txt" || p.Signature.Bundle != "{asset}.sigstore.json" ||
		p.Signature.Identity != "https://github.com/"+boeSource+"/.github/workflows/release.yml@refs/tags/{version}" ||
		p.Signature.Issuer != "https://token.actions.githubusercontent.com" || p.Signature.Trigger != "push" {
		return errors.New("unexpected BoE promotion destination, source or signer policy")
	}
	return nil
}

// An annotated tag binds the exact release name and commit. A lightweight tag
// could move independently of the source release.
func (g *GitHub) boeSourceCommit(ctx context.Context, p Product, tag string) (string, error) {
	get := func(suffix string, out any) error {
		return g.do(ctx, http.MethodGet, g.API+"/repos/"+p.Source+suffix, "application/vnd.github+json", nil, "", out)
	}
	var repo struct {
		ID       int64
		FullName string `json:"full_name"`
	}
	if err := get("", &repo); err != nil {
		return "", err
	}
	if repo.FullName != p.Source || strconv.FormatInt(repo.ID, 10) != p.RepositoryID {
		return "", fmt.Errorf("unexpected BoE repository identity %s (%d)", repo.FullName, repo.ID)
	}
	type object struct{ SHA, Type string }
	var ref struct {
		Ref    string
		Object object
	}
	if err := get("/git/ref/tags/"+tag, &ref); err != nil {
		return "", err
	}
	if ref.Ref != "refs/tags/"+tag || ref.Object.Type != "tag" || !boeSHA1.MatchString(ref.Object.SHA) {
		return "", fmt.Errorf("expected an annotated source tag for %s", tag)
	}
	var annotated struct {
		SHA, Tag     string
		Object       object
		Verification struct {
			Verified bool
			Reason   string
		}
	}
	if err := get("/git/tags/"+ref.Object.SHA, &annotated); err != nil {
		return "", err
	}
	if annotated.Tag != tag || annotated.SHA != ref.Object.SHA || annotated.Object.Type != "commit" ||
		!boeSHA1.MatchString(annotated.Object.SHA) || !annotated.Verification.Verified || annotated.Verification.Reason != "valid" {
		return "", fmt.Errorf("invalid or unverified annotated source tag %s", tag)
	}
	return annotated.Object.SHA, nil
}

func checkBOEAssets(want []string, release Release) error {
	if !release.Prerelease || release.PublishedAt.IsZero() {
		return errors.New("BoE source must be a published prerelease")
	}
	expected := make(map[string]bool, len(want))
	for _, file := range want {
		if !filepath.IsLocal(file) || filepath.Base(file) != file || expected[file] {
			return fmt.Errorf("invalid or duplicate BoE asset name %q", file)
		}
		expected[file] = true
	}
	seenIDs := map[int64]bool{}
	for _, a := range release.Assets {
		if !expected[a.Name] || seenIDs[a.ID] || a.ID < 1 {
			return fmt.Errorf("unexpected or duplicate BoE release asset %q", a.Name)
		}
		seenIDs[a.ID] = true
		delete(expected, a.Name)
		limit := int64(512 << 20)
		switch {
		case strings.HasSuffix(a.Name, ".sigstore.json"):
			limit = 64 << 10
		case a.Name == boeCatalogName || a.Name == "checksums.txt":
			limit = boeMaxMetadata
		}
		if a.Size < 1 || a.Size > limit || !strings.HasPrefix(a.Digest, "sha256:") || !boeSHA256.MatchString(strings.TrimPrefix(a.Digest, "sha256:")) {
			return fmt.Errorf("invalid size or digest for %s", a.Name)
		}
	}
	for _, file := range want {
		if expected[file] {
			return fmt.Errorf("source release has no %s", file)
		}
	}
	return nil
}

func (g *GitHub) downloadBOE(ctx context.Context, source string, a ReleaseAsset, path string) error {
	// Derive the API destination from the checked repository and numeric ID.
	u := fmt.Sprintf("%s/repos/%s/releases/assets/%d", g.API, source, a.ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, f), io.LimitReader(resp.Body, a.Size+1))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if n != a.Size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != a.Digest {
		return errors.New("source asset size or digest mismatch")
	}
	return closeErr
}

// After cosign verifies the bundle, check the immutable repository ID in the
// same Fulcio leaf. The workflow repository name alone can be reused.
func checkBOERepositoryID(path, want string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var bundle struct {
		VerificationMaterial struct {
			Certificate struct {
				RawBytes []byte `json:"rawBytes"`
			} `json:"certificate"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal(b, &bundle); err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(bundle.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		return fmt.Errorf("read signing certificate: %w", err)
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}) {
			var id string
			if rest, err := asn1.Unmarshal(ext.Value, &id); err == nil && len(rest) == 0 && id == want {
				return nil
			}
		}
	}
	return errors.New("signing certificate has missing or wrong repository ID")
}
