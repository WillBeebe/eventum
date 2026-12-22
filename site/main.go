// Command site builds and verifies the static Eventum documentation site (https://eventum.fyi).
// Uses only the Go standard library with zero network access required.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const briefPlaceholder = "{{AGENT_BRIEF}}"

var staticAssets = []string{
	"engineering.html",
	"fonts.css",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"style.css",
	"identity.css",
	"ecosystem.js",
	"site.js",
	"identity.js",
	"logo.svg",
	"favicon.svg",
	"favicon.png",
	"favicon.ico",
	"device-dark.svg",
	"device-light.svg",
	"robots.txt",
	"sitemap.xml",
	"vercel.json",
}

var fontAssets = []string{
	"fonts/anton.woff2",
	"fonts/anton-OFL.txt",
	"fonts/instrument-sans.woff2",
	"fonts/instrument-sans-OFL.txt",
	"fonts/ibm-plex-mono-400.woff2",
	"fonts/ibm-plex-mono-500.woff2",
	"fonts/ibm-plex-mono-600.woff2",
	"fonts/ibm-plex-mono-OFL.txt",
}

var cssAssets = []string{
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"style.css",
	"identity.css",
}

var textAssets = []string{
	"engineering.html",
	"fonts.css",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"style.css",
	"identity.css",
	"ecosystem.js",
	"site.js",
	"identity.js",
	"logo.svg",
	"favicon.svg",
	"device-dark.svg",
	"device-light.svg",
	"robots.txt",
	"sitemap.xml",
	"vercel.json",
}

var requiredIndexIDs = []string{
	"main",
	"clock",
	"numbers",
	"semantics",
	"loop",
	"simulator",
	"boundaries",
	"qualification",
	"start",
	"guide",
	"cid-eventum-mount",
	"copy-agent-brief",
	"agent-brief-text",
	"copy-status",
}

var requiredEngineeringPlates = []string{
	"cat-evt-001",
	"cat-evt-002",
	"cat-evt-003",
	"cat-evt-004",
}

var (
	cssImportRE      = regexp.MustCompile(`(?i)@import\b`)
	cssURLRE         = regexp.MustCompile(`(?i)(?:url|src|image|image-set)\s*\(`)
	fontURLCaptureRE = regexp.MustCompile(`(?i)url\s*\(\s*["']?([^"')]+)["']?\s*\)`)
	localFontURLRE   = regexp.MustCompile(`^fonts/[a-z0-9-]+\.woff2$`)
	inlineStyleRE    = regexp.MustCompile(`(?i)(?:\sstyle=|<style\b)`)
	privateRE        = regexp.MustCompile(
		`(?i)(?:\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|` +
			`172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|` +
			`100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})\b|` +
			`/Users/|/usr/local/google/|/private/tmp/|/root/|/var/lib/|~/repos/|\.\./shared/)`,
	)
	placeholderRE     = regexp.MustCompile(`\{\{[A-Z_]+\}\}`)
	unsafeMediaTagRE  = regexp.MustCompile(`(?i)<(?:video|audio|canvas|iframe|object|embed)\b`)
	externalImgSrcRE  = regexp.MustCompile(`(?i)<img\b[^>]*\bsrc=["']https?:`)
	htmlIDRE          = regexp.MustCompile(`\sid="([^"]+)"`)
	engMetaDescRE     = regexp.MustCompile(`(?i)<meta\b[^>]*name=["']description["'][^>]*content=["'][^"']+["']`)
	engCanonicalRE    = regexp.MustCompile(`(?i)<link\b[^>]*rel=["']canonical["'][^>]*href=["']https://eventum\.fyi/engineering\.html["']`)
	tagRefRE          = regexp.MustCompile(`(?i)<(script|link)\b([^>]*)>`)
	canonicalAttrRE   = regexp.MustCompile(`(?i)\brel=["']canonical["']`)
	externalRefAttrRE = regexp.MustCompile(`(?i)\b(?:src|href)=["']https?:`)
)

type options struct {
	check    bool
	siteRoot string
	outDir   string
	brief    string
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "eventum-site:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("eventum-site", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opt options
	fs.BoolVar(&opt.check, "check", false, "verify templates, assets, guardrails, and vercel.json without writing dist/")
	fs.StringVar(&opt.siteRoot, "site", "", "path to site directory (default: auto-detected site/)")
	fs.StringVar(&opt.outDir, "out", "", "output directory for built assets (default: <site>/dist)")
	fs.StringVar(&opt.brief, "brief", "", "path to canonical agents.md (default: <site>/agents.md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	root, err := resolveSiteRoot(opt.siteRoot)
	if err != nil {
		return err
	}
	opt.siteRoot = root
	if opt.outDir == "" {
		opt.outDir = filepath.Join(root, "dist")
	}
	if opt.brief == "" {
		opt.brief = filepath.Join(root, "agents.md")
	}
	return execute(opt, stdout)
}

func resolveSiteRoot(explicit string) (string, error) {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", err
		}
		if !isSiteRoot(abs) {
			return "", fmt.Errorf("not an Eventum site root: %s", abs)
		}
		return abs, nil
	}
	if cwd, err := os.Getwd(); err == nil {
		for _, cand := range []string{
			cwd,
			filepath.Join(cwd, "site"),
			filepath.Join(cwd, "..", "site"),
		} {
			if isSiteRoot(cand) {
				return filepath.Abs(cand)
			}
		}
	}
	return "", errors.New("could not locate Eventum site directory; pass -site")
}

func isSiteRoot(dir string) bool {
	for _, probe := range []string{"index.html", "engineering.html", "style.css", "fonts.css", "agents.md", "vercel.json"} {
		info, err := os.Stat(filepath.Join(dir, probe))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func execute(opt options, stdout io.Writer) error {
	briefBytes, err := os.ReadFile(opt.brief)
	if err != nil {
		return fmt.Errorf("read agents.md: %w", err)
	}
	if len(bytes.TrimSpace(briefBytes)) == 0 {
		return errors.New("agents.md is empty")
	}
	if !utf8.Valid(briefBytes) {
		return errors.New("agents.md is not valid UTF-8")
	}
	briefText := string(briefBytes)

	tmplBytes, err := os.ReadFile(filepath.Join(opt.siteRoot, "index.html"))
	if err != nil {
		return fmt.Errorf("read index.html: %w", err)
	}
	if !utf8.Valid(tmplBytes) {
		return errors.New("index.html is not valid UTF-8")
	}
	tmpl := string(tmplBytes)
	if count := strings.Count(tmpl, briefPlaceholder); count != 1 {
		return fmt.Errorf("expected exactly 1 %s placeholder in index.html, found %d", briefPlaceholder, count)
	}
	renderedIndex := strings.Replace(tmpl, briefPlaceholder, html.EscapeString(briefText), 1)

	if err := validateIndexHTML(renderedIndex); err != nil {
		return err
	}
	if err := validateTextPrivacy("index.html", renderedIndex); err != nil {
		return err
	}
	if err := validateTextPrivacy("agents.md", briefText); err != nil {
		return err
	}

	fontsCSSBytes, err := os.ReadFile(filepath.Join(opt.siteRoot, "fonts.css"))
	if err != nil {
		return fmt.Errorf("read fonts.css: %w", err)
	}
	if err := validateFontsCSSBytes(fontsCSSBytes); err != nil {
		return err
	}

	for _, name := range cssAssets {
		raw, err := os.ReadFile(filepath.Join(opt.siteRoot, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if err := validateCSSBytes(name, raw); err != nil {
			return err
		}
	}

	for _, name := range textAssets {
		raw, err := os.ReadFile(filepath.Join(opt.siteRoot, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if !utf8.Valid(raw) {
			return fmt.Errorf("%s is not valid UTF-8", name)
		}
		text := string(raw)
		if err := validateTextPrivacy(name, text); err != nil {
			return err
		}
		if name == "engineering.html" {
			if err := validateEngineeringHTML(text); err != nil {
				return err
			}
		}
	}

	if err := checkVercelJSON(filepath.Join(opt.siteRoot, "vercel.json")); err != nil {
		return err
	}
	rootVercel := filepath.Join(filepath.Dir(opt.siteRoot), "vercel.json")
	if _, err := os.Stat(rootVercel); err == nil {
		if err := checkVercelJSON(rootVercel); err != nil {
			return fmt.Errorf("root vercel.json: %w", err)
		}
	}

	for _, name := range append(append([]string{}, staticAssets...), fontAssets...) {
		info, err := os.Stat(filepath.Join(opt.siteRoot, filepath.FromSlash(name)))
		if err != nil {
			return fmt.Errorf("missing required asset %s: %w", name, err)
		}
		if info.IsDir() || info.Size() == 0 {
			return fmt.Errorf("required asset %s must be a non-empty file", name)
		}
	}

	if opt.check {
		fmt.Fprintf(stdout, "Checked Eventum site (%d static assets + %d font assets + index.html + agents.md)\n", len(staticAssets), len(fontAssets))
		return nil
	}

	if err := writeDist(opt.siteRoot, opt.outDir, renderedIndex, briefBytes); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Built %s (%d files)\n", opt.outDir, len(staticAssets)+len(fontAssets)+2)
	return nil
}

func validateTextPrivacy(name, text string) error {
	if m := privateRE.FindString(text); m != "" {
		return fmt.Errorf("private infrastructure or local path %q found in %s", m, name)
	}
	return nil
}

func validateCSSBytes(name string, raw []byte) error {
	if bytes.ContainsRune(raw, '\\') {
		return fmt.Errorf("CSS escapes are not allowed in %s", name)
	}
	if cssImportRE.Match(raw) {
		return fmt.Errorf("%s contains @import", name)
	}
	if cssURLRE.Match(raw) {
		return fmt.Errorf("%s references an unapproved CSS url/image function", name)
	}
	return nil
}

func validateFontsCSSBytes(raw []byte) error {
	if bytes.ContainsRune(raw, '\\') {
		return errors.New("CSS escapes are not allowed in fonts.css")
	}
	if cssImportRE.Match(raw) {
		return errors.New("fonts.css contains @import")
	}
	matches := fontURLCaptureRE.FindAllSubmatch(raw, -1)
	if len(matches) == 0 {
		return errors.New("fonts.css must reference local woff2 font files")
	}
	for _, m := range matches {
		u := strings.TrimSpace(string(m[1]))
		if !localFontURLRE.MatchString(u) {
			return fmt.Errorf("fonts.css contains unapproved url %q", u)
		}
	}
	return nil
}

func validateNoExternalAssets(name, text string) error {
	for _, m := range tagRefRE.FindAllStringSubmatch(text, -1) {
		tag := strings.ToLower(m[1])
		attrs := m[2]
		if tag == "link" && canonicalAttrRE.MatchString(attrs) {
			continue
		}
		if externalRefAttrRE.MatchString(attrs) {
			return fmt.Errorf("%s must not load external script or stylesheet URLs", name)
		}
	}
	return nil
}

func validateIndexHTML(rendered string) error {
	if placeholderRE.MatchString(rendered) {
		return errors.New("rendered index.html contains unresolved template placeholder")
	}
	if unsafeMediaTagRE.MatchString(rendered) {
		return errors.New("rendered index.html contains unapproved media tag")
	}
	if inlineStyleRE.MatchString(rendered) {
		return errors.New("rendered index.html must not contain inline style attributes or <style> blocks")
	}
	if externalImgSrcRE.MatchString(rendered) {
		return errors.New("rendered index.html must not load external image URLs")
	}
	if !strings.Contains(rendered, `data-root="."`) || !strings.Contains(rendered, `data-project="eventum"`) || !strings.Contains(rendered, `data-page="index"`) {
		return errors.New(`index.html must bind data-root=".", data-project="eventum", and data-page="index"`)
	}
	if !strings.Contains(rendered, `data-world="eventum"`) || !strings.Contains(rendered, `data-cid-mount="eventum"`) {
		return errors.New(`index.html must bind data-world="eventum" and data-cid-mount="eventum"`)
	}
	for _, asset := range []string{
		"./fonts.css",
		"./tokens.css",
		"./shell.css",
		"./identity.css",
		"./style.css",
		"./ecosystem.js",
		"./identity.js",
		"./site.js",
		"./favicon.svg",
		"./favicon.png",
		"./favicon.ico",
	} {
		if !strings.Contains(rendered, asset) {
			return fmt.Errorf("index.html missing required asset reference %s", asset)
		}
	}
	if err := validateNoExternalAssets("index.html", rendered); err != nil {
		return err
	}
	counts := map[string]int{}
	for _, m := range htmlIDRE.FindAllStringSubmatch(rendered, -1) {
		counts[m[1]]++
		if counts[m[1]] > 1 {
			return fmt.Errorf("duplicate HTML id %q in index.html", m[1])
		}
	}
	for _, id := range requiredIndexIDs {
		if counts[id] != 1 {
			return fmt.Errorf("index.html missing required element id %q", id)
		}
	}
	return nil
}

func validateEngineeringHTML(text string) error {
	if !strings.Contains(text, `data-root="."`) || !strings.Contains(text, `data-project="eventum"`) || !strings.Contains(text, `data-page="engineering"`) {
		return errors.New(`engineering.html must bind data-root=".", data-project="eventum", and data-page="engineering"`)
	}
	if inlineStyleRE.MatchString(text) {
		return errors.New("engineering.html must not contain inline style attributes or <style> blocks")
	}
	if strings.Contains(text, `href="./style.css"`) {
		return errors.New("engineering.html must not load homepage style.css")
	}
	for _, asset := range []string{
		"./fonts.css",
		"./tokens.css",
		"./shell.css",
		"./blueprint.css",
		"./identity.css",
		"./ecosystem.js",
		"./identity.js",
		"./favicon.svg",
		"./favicon.png",
		"./favicon.ico",
	} {
		if !strings.Contains(text, asset) {
			return fmt.Errorf("engineering.html missing production asset reference %s", asset)
		}
	}
	if !engMetaDescRE.MatchString(text) {
		return errors.New("engineering.html must include a meta description")
	}
	if !engCanonicalRE.MatchString(text) {
		return errors.New("engineering.html must include canonical link https://eventum.fyi/engineering.html")
	}
	if err := validateNoExternalAssets("engineering.html", text); err != nil {
		return err
	}
	seenIDs := map[string]bool{}
	for _, m := range htmlIDRE.FindAllStringSubmatch(text, -1) {
		if seenIDs[m[1]] {
			return fmt.Errorf("duplicate HTML id %q in engineering.html", m[1])
		}
		seenIDs[m[1]] = true
	}
	if !seenIDs["loop"] {
		return errors.New("engineering.html missing required section id \"loop\"")
	}
	for _, plate := range requiredEngineeringPlates {
		if !strings.Contains(text, fmt.Sprintf(`data-bp-id="%s"`, plate)) {
			return fmt.Errorf("engineering.html missing blueprint plate %s", plate)
		}
	}
	for k := 1; k <= 26; k++ {
		cid := fmt.Sprintf("c%d", k)
		if !seenIDs[cid] {
			return fmt.Errorf("engineering.html missing numbered note id %q", cid)
		}
	}
	return nil
}

func checkVercelJSON(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("%s is not valid UTF-8", path)
	}
	var doc struct {
		BuildCommand    string `json:"buildCommand"`
		OutputDirectory string `json:"outputDirectory"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("invalid vercel.json (%s): %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing data in %s", path)
	}
	if len(doc.BuildCommand) > 256 {
		return fmt.Errorf("buildCommand in %s exceeds Vercel 256-char limit (%d)", path, len(doc.BuildCommand))
	}
	if doc.OutputDirectory == "" {
		return fmt.Errorf("outputDirectory missing in %s", path)
	}
	return nil
}

func writeDist(siteRoot, outDir, renderedIndex string, briefBytes []byte) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	allowed := map[string]struct{}{
		"index.html": {},
		"agents.md":  {},
		"fonts":      {},
	}
	for _, name := range staticAssets {
		allowed[name] = struct{}{}
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, ok := allowed[entry.Name()]; !ok || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("use a clean output directory for the static site")
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "index.html"), []byte(renderedIndex), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "agents.md"), briefBytes, 0o644); err != nil {
		return err
	}
	for _, name := range staticAssets {
		if err := copyFile(filepath.Join(siteRoot, name), filepath.Join(outDir, name)); err != nil {
			return err
		}
	}
	fontsDir := filepath.Join(outDir, "fonts")
	if err := os.MkdirAll(fontsDir, 0o755); err != nil {
		return err
	}
	allowedFonts := map[string]struct{}{}
	for _, rel := range fontAssets {
		allowedFonts[filepath.Base(rel)] = struct{}{}
	}
	if fEntries, err := os.ReadDir(fontsDir); err == nil {
		for _, entry := range fEntries {
			if _, ok := allowedFonts[entry.Name()]; !ok || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("use a clean fonts directory for the static site")
			}
		}
	}
	for _, rel := range fontAssets {
		src := filepath.Join(siteRoot, filepath.FromSlash(rel))
		dst := filepath.Join(outDir, filepath.FromSlash(rel))
		if err := copyFile(src, dst); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
