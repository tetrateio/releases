package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
)

func (gh *GitHub) checkDestination(ctx context.Context, repo, release string) error {
	old, err := gh.releaseByTagAny(ctx, repo, release, true)
	if err != nil {
		return fmt.Errorf("find destination release: %w", err)
	}
	if old != nil {
		return fmt.Errorf("destination release %s already exists", release)
	}
	// Even an incomplete or malformed destination tag occupies this name.
	err = gh.do(ctx, http.MethodGet, gh.API+"/repos/"+repo+"/git/ref/tags/"+url.PathEscape(release), "application/vnd.github+json", nil, "", nil)
	if err == nil {
		return fmt.Errorf("destination tag %s already exists", release)
	}
	var status *StatusError
	if !errors.As(err, &status) || status.Code != http.StatusNotFound {
		return fmt.Errorf("check destination tag: %w", err)
	}
	return nil
}

// promoteRouter publishes before pushing the index so a private draft is never indexed.
func promoteRouter(ctx context.Context, gh *GitHub, dir, repo, name, tag, sourceCommit string, src Release, p Product, work string, want []string, mPath string, m Manifest, idx Index) error {
	release := p.TagPrefix + tag
	if err := gh.checkDestination(ctx, repo, release); err != nil {
		return err
	}
	body := releaseBody(name, tag, p.Source, sourceCommit, "")
	draft, err := gh.CreateDraft(ctx, repo, release, name+" "+tag, body, m.Prerelease)
	if err != nil {
		return fmt.Errorf("create draft: %w", err)
	}
	// Once creation is attempted, leave the draft for inspection on every failure.
	for _, f := range want {
		fmt.Printf("Uploading %s\n", f)
		if err := gh.UploadAsset(ctx, repo, draft.ID, f, filepath.Join(work, f)); err != nil {
			return fmt.Errorf("upload %s: %w", f, err)
		}
	}
	if err := writeJSON(mPath, m); err != nil {
		return err
	}
	if err := writeJSON(indexPath(dir, name), idx); err != nil {
		return err
	}
	if _, err := git(dir, "add", "--", name); err != nil {
		return err
	}
	if _, err := git(dir, "commit", "-S", "-m", fmt.Sprintf("Add %s %s", name, tag)); err != nil {
		return err
	}
	sha, err := git(dir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if _, err := git(dir, "push", "origin", "HEAD:refs/tags/"+release); err != nil {
		return fmt.Errorf("create destination tag: %w", err)
	}
	if err := gh.verifyDraft(ctx, repo, draft.ID, release, want, work); err != nil {
		return err
	}
	pub, err := gh.Publish(ctx, repo, draft.ID, sha, false)
	if err != nil {
		return fmt.Errorf("publish %s: %w. Inspect the release and local commit before recovery", release, err)
	}
	if pub.ID != draft.ID || pub.Draft || pub.Tag != release {
		return fmt.Errorf("publish returned an unexpected release for %s", release)
	}
	// A successful response is not enough if the release has since changed.
	var confirmed Release
	if err := gh.do(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/releases/%d", gh.API, repo, draft.ID), "application/vnd.github+json", nil, "", &confirmed); err != nil {
		return fmt.Errorf("confirm publication: %w", err)
	}
	if confirmed.ID != draft.ID || confirmed.Draft || confirmed.Tag != release {
		return fmt.Errorf("release %s is not confirmed public", release)
	}
	if _, err := git(dir, "push", "origin", "HEAD:main"); err != nil {
		if _, fetchErr := git(dir, "fetch", "--quiet", "origin", "main"); fetchErr != nil {
			return fmt.Errorf("push failed: %v; cannot reconcile origin/main: %w", err, fetchErr)
		}
		if _, ancestorErr := git(dir, "merge-base", "--is-ancestor", sha, "origin/main"); ancestorErr != nil {
			return fmt.Errorf("push failed: %v; commit %s is not confirmed on origin/main: %w", err, sha, ancestorErr)
		}
		fmt.Printf("Push acknowledgement failed, but origin/main contains %s\n", sha)
	}
	fmt.Printf("Published %s\n", pub.HTMLURL)
	for _, a := range m.Assets {
		if err := checkPublic(ctx, a.URL, a.SHA256); err != nil {
			return err
		}
	}
	for _, f := range m.ExtraFiles {
		if err := checkPublic(ctx, f.URL, f.SHA256); err != nil {
			return err
		}
	}
	return nil
}

func (g *GitHub) verifyDraft(ctx context.Context, repo string, id int64, tag string, want []string, work string) error {
	var r Release
	if err := g.do(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/releases/%d", g.API, repo, id), "application/vnd.github+json", nil, "", &r); err != nil {
		return fmt.Errorf("read draft: %w", err)
	}
	if r.ID != id || !r.Draft || r.Tag != tag {
		return fmt.Errorf("draft identity or state changed")
	}
	expected := make(map[string]string, len(want))
	for _, f := range want {
		if _, exists := expected[f]; exists {
			return fmt.Errorf("duplicate expected asset %s", f)
		}
		sum, err := fileSHA256(filepath.Join(work, f))
		if err != nil {
			return err
		}
		expected[f] = sum
	}
	seen := map[string]bool{}
	for page := 1; page <= 20; page++ {
		var assets []ReleaseAsset
		u := fmt.Sprintf("%s/repos/%s/releases/%d/assets?per_page=100&page=%d", g.API, repo, id, page)
		if err := g.do(ctx, http.MethodGet, u, "application/vnd.github+json", nil, "", &assets); err != nil {
			return fmt.Errorf("list draft assets: %w", err)
		}
		for _, a := range assets {
			sum, ok := expected[a.Name]
			if !ok || seen[a.Name] {
				return fmt.Errorf("unexpected or duplicate draft asset %q", a.Name)
			}
			seen[a.Name] = true
			// Use the release asset endpoint, not a URL supplied in the listing.
			a.URL = fmt.Sprintf("%s/repos/%s/releases/assets/%s", g.API, repo, url.PathEscape(fmt.Sprint(a.ID)))
			path := filepath.Join(work, ".draft-asset")
			if err := g.Download(ctx, a, path); err != nil {
				return fmt.Errorf("download draft asset %s: %w", a.Name, err)
			}
			got, err := fileSHA256(path)
			if err != nil {
				return err
			}
			if got != sum {
				return fmt.Errorf("draft asset %s digest mismatch", a.Name)
			}
		}
		if len(assets) < 100 {
			if len(seen) != len(expected) {
				return fmt.Errorf("draft asset set incomplete")
			}
			return nil
		}
	}
	return fmt.Errorf("draft asset lookup exceeded 20 pages")
}
