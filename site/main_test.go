package main

import (
	"bytes"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestBuildAndVerifyRealSite(t *testing.T) {
	siteDir, err := resolveSiteRoot(".")
	if err != nil {
		t.Fatalf("resolveSiteRoot: %v", err)
	}
	briefPath := filepath.Join(siteDir, "agents.md")
	briefBytes, err := os.ReadFile(briefPath)
	if err != nil {
		t.Fatalf("read agents.md: %v", err)
	}

	var checkOut bytes.Buffer
	if err := run([]string{"-check", "-site", siteDir, "-brief", briefPath}, &checkOut); err != nil {
		t.Fatalf("-check failed: %v", err)
	}

	outDir := filepath.Join(t.TempDir(), "dist")
	var buildOut bytes.Buffer
	if err := run([]string{"-site", siteDir, "-out", outDir, "-brief", briefPath}, &buildOut); err != nil {
		t.Fatalf("build failed: %v", err)
	}
	// Verify rebuild idempotence over the same output directory.
	if err := run([]string{"-site", siteDir, "-out", outDir, "-brief", briefPath}, &buildOut); err != nil {
		t.Fatalf("second build failed: %v", err)
	}

	expected := append([]string{"agents.md", "index.html"}, staticAssets...)
	sort.Strings(expected)
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(expected, ",") {
		t.Fatalf("dist files mismatch:\n got: %v\nwant: %v", got, expected)
	}

	gotAgents, err := os.ReadFile(filepath.Join(outDir, "agents.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotAgents, briefBytes) {
		t.Fatal("dist/agents.md does not match site/agents.md")
	}

	idxBytes, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)<textarea\b[^>]*id="agent-brief-text"[^>]*>(.*?)</textarea>`)
	m := re.FindSubmatch(idxBytes)
	if m == nil {
		t.Fatal("missing agent-brief-text textarea in dist/index.html")
	}
	if html.UnescapeString(string(m[1])) != string(briefBytes) {
		t.Fatal("rendered textarea brief in dist/index.html does not match site/agents.md")
	}

	idxStr := string(idxBytes)
	for _, needle := range []string{
		`data-world="eventum"`,
		`data-cid-mount="eventum"`,
		`id="cid-eventum-mount"`,
		`./identity.css`,
		`./identity.js`,
		`./favicon.png`,
		`./favicon.ico`,
	} {
		if !strings.Contains(idxStr, needle) {
			t.Fatalf("dist/index.html missing required identity marker %q", needle)
		}
	}

	pngBytes, err := os.ReadFile(filepath.Join(outDir, "favicon.png"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pngBytes, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatal("dist/favicon.png does not have a valid PNG header")
	}

	icoBytes, err := os.ReadFile(filepath.Join(outDir, "favicon.ico"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(icoBytes, []byte{0x00, 0x00, 0x01, 0x00}) {
		t.Fatal("dist/favicon.ico does not have a valid ICO header")
	}

	for _, dev := range []string{"device-dark.svg", "device-light.svg"} {
		devBytes, err := os.ReadFile(filepath.Join(outDir, dev))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(devBytes, []byte("<svg")) {
			t.Fatalf("dist/%s is not a valid SVG", dev)
		}
	}
}

func TestGuardrailsRejectUnsafeContent(t *testing.T) {
	if err := validateTextPrivacy("test.html", "read /usr/local/google/home/foo"); err == nil {
		t.Fatal("expected local home path to be rejected")
	}
	if err := validateTextPrivacy("test.html", "see ../shared/tokens.css"); err == nil {
		t.Fatal("expected ../shared/ reference to be rejected")
	}
	if err := validateCSSBytes("style.css", []byte(`body{background:url(x.png)}`)); err == nil {
		t.Fatal("expected CSS url() to be rejected")
	}
	if err := validateCSSBytes("style.css", []byte(`@import "x.css";`)); err == nil {
		t.Fatal("expected CSS @import to be rejected")
	}
	if err := validateNoExternalAssets("index.html", `<script src="https://cdn.example.com/x.js"></script>`); err == nil {
		t.Fatal("expected external script URL to be rejected")
	}
	if err := validateNoExternalAssets("engineering.html", `<link rel="canonical" href="https://eventum.fyi/engineering.html">`); err != nil {
		t.Fatalf("canonical link should be allowed: %v", err)
	}

	siteDir, err := resolveSiteRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	for _, f := range append([]string{"index.html", "agents.md"}, staticAssets...) {
		if err := copyFile(filepath.Join(siteDir, f), filepath.Join(tmp, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "vercel.json"), []byte("{bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-check", "-site", tmp}, io.Discard); err == nil {
		t.Fatal("expected invalid vercel.json to fail -check")
	}
}
