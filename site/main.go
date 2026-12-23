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

	"github.com/WillBeebe/eventum/site/internal/policy"
	"github.com/WillBeebe/eventum/site/internal/promisessurface"
)

const (
	briefPlaceholder    = "{{AGENT_BRIEF}}"
	promisesPlaceholder = "{{PROMISE_CARDS}}"
)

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

func verdictError(v policy.SiteVerdict, err error, context string) error {
	if err != nil {
		return err
	}
	if v.Tag() == policy.SiteVerdictTagSiteFail {
		reason, _ := v.SiteFailReason()
		if context != "" {
			return fmt.Errorf("%s: %s", context, reason.String())
		}
		return errors.New(reason.String())
	}
	return nil
}

func renderPromiseCardsHTML() (string, error) {
	specs := []struct {
		key, title, body string
	}{
		{
			key:   "do-every-time",
			title: "Do this every time",
			body:  "A build finishes. Eventum starts the lint check and the tests side by side, waits for both, and then writes one report. Restart it in the middle and it carries on.",
		},
		{
			key:   "keep-true",
			title: "Keep this true",
			body:  "Your release assessment rests on two other checks. Something underneath changes. Eventum re-checks only what that change touched, and holds the daily report until the answer is fresh.",
		},
		{
			key:   "ask-when-unsure",
			title: "If it can’t tell, it asks",
			body:  "Say the power went just as a job was starting. Did it run or not? If nobody can know, Eventum keeps the job’s place and waits for you. It doesn’t guess.",
		},
	}
	cards := make([]promisessurface.PromiseCard, 0, len(specs))
	for _, s := range specs {
		c, err := promisessurface.NewPromiseCard(s.key, s.title, s.body)
		if err != nil {
			return "", err
		}
		cards = append(cards, c)
	}
	model, err := promisessurface.NewPromisesModel(cards)
	if err != nil {
		return "", err
	}
	frame, err := promisessurface.Render(model)
	if err != nil {
		return "", err
	}
	return frame.HTML, nil
}

func execute(opt options, stdout io.Writer) error {
	briefBytes, err := os.ReadFile(opt.brief)
	if err != nil {
		return fmt.Errorf("read agents.md: %w", err)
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
	briefCount := strings.Count(tmpl, briefPlaceholder)
	bv, berr := policy.EvaluateBriefInput(len(bytes.TrimSpace(briefBytes)) > 0, utf8.Valid(briefBytes), uint64(briefCount))
	if err := verdictError(bv, berr, ""); err != nil {
		return err
	}
	if count := strings.Count(tmpl, promisesPlaceholder); count != 1 {
		return fmt.Errorf("expected exactly 1 %s placeholder in index.html, found %d", promisesPlaceholder, count)
	}
	promiseCardsHTML, err := renderPromiseCardsHTML()
	if err != nil {
		return fmt.Errorf("render promise cards: %w", err)
	}
	renderedIndex := strings.Replace(tmpl, briefPlaceholder, html.EscapeString(briefText), 1)
	renderedIndex = strings.Replace(renderedIndex, promisesPlaceholder, promiseCardsHTML, 1)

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
	v, err := policy.EvaluateCssPolicy(bytes.ContainsRune(raw, '\\'), cssImportRE.Match(raw), cssURLRE.Match(raw))
	return verdictError(v, err, name)
}

func validateFontsCSSBytes(raw []byte) error {
	matches := fontURLCaptureRE.FindAllSubmatch(raw, -1)
	allLocal := len(matches) > 0
	for _, m := range matches {
		if !localFontURLRE.MatchString(strings.TrimSpace(string(m[1]))) {
			allLocal = false
			break
		}
	}
	v, err := policy.EvaluateFontsCssPolicy(bytes.ContainsRune(raw, '\\'), cssImportRE.Match(raw), uint64(len(matches)), allLocal)
	return verdictError(v, err, "")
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
	assetsOK := true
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
			assetsOK = false
			break
		}
	}
	counts := map[string]int{}
	uniqueIDs := true
	for _, m := range htmlIDRE.FindAllStringSubmatch(rendered, -1) {
		counts[m[1]]++
		if counts[m[1]] > 1 {
			uniqueIDs = false
		}
	}
	reqIDsOK := true
	for _, id := range requiredIndexIDs {
		if counts[id] != 1 {
			reqIDsOK = false
			break
		}
	}
	v, err := policy.EvaluateIndexHtml(
		placeholderRE.MatchString(rendered),
		unsafeMediaTagRE.MatchString(rendered),
		inlineStyleRE.MatchString(rendered),
		externalImgSrcRE.MatchString(rendered),
		strings.Contains(rendered, `data-root="."`) && strings.Contains(rendered, `data-project="eventum"`) && strings.Contains(rendered, `data-page="index"`),
		strings.Contains(rendered, `data-world="eventum"`) && strings.Contains(rendered, `data-cid-mount="eventum"`),
		assetsOK,
		validateNoExternalAssets("index.html", rendered) == nil,
		uniqueIDs,
		reqIDsOK,
	)
	return verdictError(v, err, "")
}

func validateEngineeringHTML(text string) error {
	assetsOK := true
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
			assetsOK = false
			break
		}
	}
	seenIDs := map[string]bool{}
	uniqueIDs := true
	for _, m := range htmlIDRE.FindAllStringSubmatch(text, -1) {
		if seenIDs[m[1]] {
			uniqueIDs = false
		}
		seenIDs[m[1]] = true
	}
	platesOK := true
	for _, plate := range requiredEngineeringPlates {
		if !strings.Contains(text, fmt.Sprintf(`data-bp-id="%s"`, plate)) {
			platesOK = false
			break
		}
	}
	notesOK := true
	for k := 1; k <= 26; k++ {
		if !seenIDs[fmt.Sprintf("c%d", k)] {
			notesOK = false
			break
		}
	}
	v, err := policy.EvaluateEngineeringHtml(
		strings.Contains(text, `data-root="."`) && strings.Contains(text, `data-project="eventum"`) && strings.Contains(text, `data-page="engineering"`),
		inlineStyleRE.MatchString(text),
		strings.Contains(text, `href="./style.css"`),
		assetsOK,
		engMetaDescRE.MatchString(text),
		engCanonicalRE.MatchString(text),
		validateNoExternalAssets("engineering.html", text) == nil,
		uniqueIDs,
		seenIDs["loop"],
		platesOK,
		notesOK,
	)
	return verdictError(v, err, "")
}

func checkVercelJSON(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc struct {
		BuildCommand    string `json:"buildCommand"`
		OutputDirectory string `json:"outputDirectory"`
	}
	validUTF8 := utf8.Valid(raw)
	validJSON := false
	noTrailing := false
	if validUTF8 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		if dec.Decode(&doc) == nil {
			validJSON = true
			var trailing any
			noTrailing = dec.Decode(&trailing) == io.EOF
		}
	}
	v, err := policy.EvaluateVercelConfig(validUTF8, validJSON, noTrailing, uint64(len(doc.BuildCommand)), doc.OutputDirectory != "")
	return verdictError(v, err, path)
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
