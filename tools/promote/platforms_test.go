package main

import (
	"strings"
	"testing"
)

func TestUnlistedPlatformAsset(t *testing.T) {
	ps, err := loadProducts("../../products.json")
	if err != nil {
		t.Fatal(err)
	}
	router := ps.Products["router"]
	if !router.StrictPlatforms {
		t.Fatal("router must set strictPlatforms")
	}
	tag := "v0.2.0-alpha.6"
	two := router
	two.Platforms = []string{"darwin-arm64", "linux-amd64"}
	var names []string
	for _, f := range router.ExtraFileNames(tag) {
		names = append(names, f, router.BundleName(f))
	}
	for _, pl := range router.Platforms {
		names = append(names, router.AssetName(tag, pl), router.BundleName(router.AssetName(tag, pl)))
	}
	names = append(names, "LICENSE", "checksums.txt")

	for _, tc := range []struct {
		name    string
		product Product
		names   []string
		want    string
	}{
		{"three listed, three present", router, names, ""},
		{"two listed, extra binary", two, []string{"router-v0.2.0-alpha.6-linux-arm64"}, "router-v0.2.0-alpha.6-linux-arm64 for platform linux-arm64"},
		{"two listed, all files present", two, names, "for platform linux-arm64"},
		{"two listed, only an archive", two, []string{"llm-v0.2.0-alpha.6-linux-arm64.tar.gz"}, "llm-v0.2.0-alpha.6-linux-arm64.tar.gz for platform linux-arm64"},
		{"unknown platform", router, []string{"router-v0.2.0-alpha.6-windows-amd64"}, "platform windows-amd64"},
		{"other version is ignored", two, []string{"router-v0.1.0-linux-arm64"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.product.UnlistedPlatformAsset(tag, tc.names)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "products.json") {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}

	// Control: without the field the same release is accepted, so the
	// refusal above comes from the check.
	loose := two
	loose.StrictPlatforms = false
	if err := loose.UnlistedPlatformAsset(tag, names); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tetrate", "egd"} {
		if ps.Products[name].StrictPlatforms {
			t.Fatalf("%s must not set strictPlatforms", name)
		}
	}
}
