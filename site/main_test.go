package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/site/internal/policy"
	"github.com/WillBeebe/eventum/site/internal/promisessurface"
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

	expected := append([]string{"agents.md", "fonts", "index.html"}, staticAssets...)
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

	var expectedFonts []string
	for _, rel := range fontAssets {
		expectedFonts = append(expectedFonts, filepath.Base(rel))
	}
	sort.Strings(expectedFonts)
	fontEntries, err := os.ReadDir(filepath.Join(outDir, "fonts"))
	if err != nil {
		t.Fatal(err)
	}
	var gotFonts []string
	for _, e := range fontEntries {
		gotFonts = append(gotFonts, e.Name())
	}
	sort.Strings(gotFonts)
	if strings.Join(gotFonts, ",") != strings.Join(expectedFonts, ",") {
		t.Fatalf("dist/fonts mismatch:\n got: %v\nwant: %v", gotFonts, expectedFonts)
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
		`id="loop"`,
		`./fonts.css`,
		`./identity.css`,
		`./identity.js`,
		`./favicon.png`,
		`./favicon.ico`,
	} {
		if !strings.Contains(idxStr, needle) {
			t.Fatalf("dist/index.html missing required marker %q", needle)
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

	// Verify embedded golden scenario digests in site/site.js and engineering.html
	// match live engine.Simulate output on examples/scenarios.json.
	repoRoot := filepath.Dir(siteDir)
	rawReg, err := os.ReadFile(filepath.Join(repoRoot, "examples", "registry.json"))
	if err != nil {
		t.Fatalf("read examples/registry.json: %v", err)
	}
	rawScen, err := os.ReadFile(filepath.Join(repoRoot, "examples", "scenarios.json"))
	if err != nil {
		t.Fatalf("read examples/scenarios.json: %v", err)
	}
	results, traces, err := engine.Simulate(context.Background(), rawReg, rawScen)
	if err != nil {
		t.Fatalf("engine.Simulate: %v", err)
	}
	if len(results) != 6 || len(traces) != 6 {
		t.Fatalf("expected 6 golden scenarios, got %d results / %d traces", len(results), len(traces))
	}
	siteJS, err := os.ReadFile(filepath.Join(outDir, "site.js"))
	if err != nil {
		t.Fatal(err)
	}
	engHTML, err := os.ReadFile(filepath.Join(outDir, "engineering.html"))
	if err != nil {
		t.Fatal(err)
	}
	for i, tr := range traces {
		if len(results[i].Mismatches) != 0 {
			t.Fatalf("scenario %s had mismatches: %v", tr.CaseID, results[i].Mismatches)
		}
		if !bytes.Contains(siteJS, []byte(tr.FinalStateDigest)) {
			t.Fatalf("dist/site.js missing live trace digest %s for %s", tr.FinalStateDigest, tr.CaseID)
		}
		if !bytes.Contains(engHTML, []byte(tr.FinalStateDigest)) {
			t.Fatalf("dist/engineering.html missing live trace digest %s for %s", tr.FinalStateDigest, tr.CaseID)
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
	if err := validateFontsCSSBytes([]byte(`@font-face{src:url("https://fonts.gstatic.com/a.woff2")}`)); err == nil {
		t.Fatal("expected external font URL to be rejected")
	}
	if err := validateFontsCSSBytes([]byte(`@font-face{src:url("fonts/anton.woff2") format("woff2")}`)); err != nil {
		t.Fatalf("local font URL should be allowed: %v", err)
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
	if err := os.MkdirAll(filepath.Join(tmp, "fonts"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range fontAssets {
		if err := copyFile(filepath.Join(siteDir, filepath.FromSlash(rel)), filepath.Join(tmp, filepath.FromSlash(rel))); err != nil {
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

func TestFariSourceHashSyncAndPromiseSurface(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want string
	}{
		{"policy.fari", policy.SourceSHA256},
		{"promises_surface.fari", promisessurface.SourceSHA256},
	} {
		raw, err := os.ReadFile(tc.src)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != tc.want {
			t.Fatalf("%s generated Go code out of sync: got %s want %s", tc.src, got, tc.want)
		}
	}
	rendered, err := renderPromiseCardsHTML()
	if err != nil {
		t.Fatalf("renderPromiseCardsHTML: %v", err)
	}
	for _, want := range []string{`class="trio gap"`, `<h3>Do this every time</h3>`, `<h3>Keep this true</h3>`, `<h3>If it can’t tell, it asks</h3>`} {
		if !strings.Contains(rendered, want) {
			t.Errorf("promise surface missing %q in %s", want, rendered)
		}
	}

	// Verify embedded site_policy.fari SHA-256 sync in site.js and run GJS parity checks.
	fariRaw, err := os.ReadFile("site_policy.fari")
	if err != nil {
		t.Fatal(err)
	}
	fariSum := sha256.Sum256(fariRaw)
	wantHeader := "// Source SHA256: " + hex.EncodeToString(fariSum[:])
	siteJS, err := os.ReadFile("site.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(siteJS), "/* BEGIN faric app -experimental-app -profile js -global __eventumSitePolicy site_policy.fari */") ||
		!strings.Contains(string(siteJS), wantHeader) ||
		!strings.Contains(string(siteJS), "/* END faric app */") {
		t.Fatalf("site.js embedded site_policy.fari block out of sync (want %s)", wantHeader)
	}
	if gjs, err := exec.LookPath("gjs"); err == nil {
		script := `
globalThis.window = globalThis;
globalThis.document = {
  getElementById: () => null,
  querySelector: () => null,
  querySelectorAll: () => [],
  readyState: "loading",
  addEventListener: () => {},
};
` + string(siteJS) + `
const P = globalThis.__eventumSitePolicy;
function assert(c, m) { if (!c) throw new Error("FAIL: " + m); }
assert(P.eventum_site_boundaries_ok() === true, "boundaries");
for (let i = 0; i <= 4; i++) assert(P.safety_hold_sticky(BigInt(i)) === true, "sticky " + i);
assert(P.review_state_label("café") === "café", "non-ASCII passthrough");
let threw = false;
try { P.review_state_label("a".repeat(33)); } catch (_) { threw = true; }
assert(threw, "cap+1 rejected cleanly");
`
		tmp := filepath.Join(t.TempDir(), "check.js")
		if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(gjs, tmp).CombinedOutput()
		if err != nil {
			t.Fatalf("gjs eventum site.js parity failed: %v\n%s", err, out)
		}
	}
}
