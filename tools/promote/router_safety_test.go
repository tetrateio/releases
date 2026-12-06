package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouterDraftVerification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		assets  []ReleaseAsset
		content string
		fail    bool
	}{
		{"exact", []ReleaseAsset{{ID: 1, Name: "LICENSE"}}, "verified", false},
		{"missing", nil, "verified", true},
		{"extra", []ReleaseAsset{{ID: 1, Name: "LICENSE"}, {ID: 2, Name: "extra"}}, "verified", true},
		{"duplicate", []ReleaseAsset{{ID: 1, Name: "LICENSE"}, {ID: 2, Name: "LICENSE"}}, "verified", true},
		{"changed bytes", []ReleaseAsset{{ID: 1, Name: "LICENSE"}}, "changed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("verified"), 0600); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/releases/1/assets"):
					json.NewEncoder(w).Encode(tc.assets)
				case strings.HasSuffix(r.URL.Path, "/releases/1"):
					fmt.Fprint(w, `{"id":1,"tag_name":"router/v1.0.0","draft":true}`)
				case strings.Contains(r.URL.Path, "/releases/assets/"):
					fmt.Fprint(w, tc.content)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			gh := &GitHub{API: srv.URL, HTTP: srv.Client()}
			err := gh.verifyDraft(context.Background(), "x/y", 1, "router/v1.0.0", []string{"LICENSE"}, dir)
			if (err != nil) != tc.fail {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestReleaseLookupIncomplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs := make([]Release, 100)
		json.NewEncoder(w).Encode(rs)
	}))
	defer srv.Close()
	gh := &GitHub{API: srv.URL, HTTP: srv.Client()}
	if _, err := gh.releaseByTagAny(context.Background(), "x/y", "router/v1.0.0", true); err == nil {
		t.Fatal("incomplete lookup succeeded")
	}
}

func TestRouterRefusesExistingDestination(t *testing.T) {
	for _, kind := range []string{"draft", "published", "tag", "lookup error"} {
		t.Run(kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/releases") {
					if kind == "lookup error" {
						http.Error(w, "failure", 500)
						return
					}
					if kind == "draft" || kind == "published" {
						json.NewEncoder(w).Encode([]Release{{Tag: "router/v1.0.0", Draft: kind == "draft"}})
						return
					}
					fmt.Fprint(w, `[]`)
					return
				}
				if kind == "tag" {
					fmt.Fprint(w, `{"object":{"sha":"abc","type":"commit"}}`)
					return
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()
			gh := &GitHub{API: srv.URL, HTTP: srv.Client()}
			err := promoteRouter(context.Background(), gh, t.TempDir(), "x/y", "router", "v1.0.0", "abc", Release{}, Product{TagPrefix: "router/"}, "", nil, "", Manifest{}, Index{})
			if err == nil {
				t.Fatal("existing destination accepted")
			}
			if kind == "tag" && !strings.Contains(err.Error(), "destination tag router/v1.0.0 already exists") {
				t.Fatalf("wrong error: %v", err)
			}
		})
	}
}

func TestRouterDraftOmitsPrivateNotes(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/releases"):
			fmt.Fprint(w, `[]`)
		case r.Method == http.MethodGet:
			http.NotFound(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/releases"):
			var payload struct {
				Body       string `json:"body"`
				Prerelease bool   `json:"prerelease"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			body = payload.Body
			if !payload.Prerelease {
				t.Error("draft not prerelease")
			}
			fmt.Fprint(w, `{"id":1}`)
		default:
			http.Error(w, "stop", 500)
		}
	}))
	defer srv.Close()
	gh := &GitHub{API: srv.URL, Upload: srv.URL, HTTP: srv.Client()}
	err := promoteRouter(context.Background(), gh, t.TempDir(), "x/y", "router", "v1.0.0-alpha.1", "abc", Release{Body: "private secret"}, Product{TagPrefix: "router/", Source: "source/repo"}, t.TempDir(), []string{"missing"}, "", Manifest{Prerelease: true}, Index{})
	if err == nil || body == "" || strings.Contains(body, "private secret") {
		t.Fatalf("body %q, error %v", body, err)
	}
}
