package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestHTTPStaticServerSetsContentSecurityPolicy(t *testing.T) {
	root, err := os.MkdirTemp("", "gohttpserver-csp-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)

	server := NewHTTPStaticServer(root, true)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)

	server.ServeHTTP(recorder, request)

	if got := recorder.Header().Get("Content-Security-Policy"); got != contentSecurityPolicy {
		t.Fatalf("Content-Security-Policy header = %q, want %q", got, contentSecurityPolicy)
	}
}

// The CSP is only worth having if it forbids inline code. Guard the constant so
// that nobody quietly re-adds 'unsafe-inline' to make some new inline snippet
// work.
func TestContentSecurityPolicyForbidsInlineCode(t *testing.T) {
	if strings.Contains(contentSecurityPolicy, "unsafe-inline") {
		t.Fatalf("CSP must not allow 'unsafe-inline': %q", contentSecurityPolicy)
	}
	if strings.Contains(contentSecurityPolicy, "unsafe-eval") {
		t.Fatalf("CSP must not allow 'unsafe-eval': %q", contentSecurityPolicy)
	}
}

var inlineScriptRe = regexp.MustCompile(`(?is)<script[^>]*>\s*[^\s<]`)

// The counterpart of the test above: the CSP can only stay strict as long as no
// template carries an inline <script> or <style>.
func TestAssetTemplatesHaveNoInlineCode(t *testing.T) {
	pages, err := filepath.Glob("assets/*.html")
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) == 0 {
		t.Fatal("no html template found under assets/")
	}
	for _, page := range pages {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		body := string(data)
		if inlineScriptRe.MatchString(body) {
			t.Errorf("%s contains an inline <script> body", page)
		}
		if strings.Contains(strings.ToLower(body), "<style") {
			t.Errorf("%s contains an inline <style> block", page)
		}
		if strings.Contains(body, " style=\"") {
			t.Errorf("%s contains an inline style attribute", page)
		}
	}
}

// The README preview renders attacker controlled markdown. Two defences must
// stay in place: the showdown option that upstream added, and the DOMParser
// allow-list sanitizer that actually enforces it.
func TestReadmePreviewSanitizesMarkdown(t *testing.T) {
	data, err := os.ReadFile("assets/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)

	for _, needle := range []string{"noHTML: true", "sanitizeHTML", "DOMParser"} {
		if !strings.Contains(app, needle) {
			t.Errorf("app.js must keep %q for the README preview defence", needle)
		}
	}
	if !strings.Contains(app, "makeHtml") {
		t.Fatal("app.js no longer renders markdown at all")
	}
	// Every makeHtml() result has to go through sanitizeHTML() before it can
	// reach the DOM.
	for _, line := range strings.Split(app, "\n") {
		if strings.Contains(line, "makeHtml(") && !strings.Contains(line, "sanitizeHTML(") {
			t.Errorf("unsanitized markdown render: %s", strings.TrimSpace(line))
		}
	}
}

// File names and paths come from the file system and are rendered as-is. The
// front-end must never build markup by string concatenation.
func TestFrontendNeverUsesInnerHTML(t *testing.T) {
	scripts := []string{"assets/js/app.js", "assets/js/ipa-install.js", "assets/js/video-player.js"}
	banned := []string{".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write"}
	for _, script := range scripts {
		data, err := os.ReadFile(script)
		if err != nil {
			t.Fatal(err)
		}
		for _, needle := range banned {
			if strings.Contains(string(data), needle) {
				t.Errorf("%s uses %s; use textContent / createElement instead", script, needle)
			}
		}
	}
}

// The whole point of embedding the assets is that the server works offline and
// leaks nothing to third parties.
func TestAssetsReferenceNoExternalResource(t *testing.T) {
	// Third party libraries carry license URLs in their comment headers; only
	// first party files are checked.
	firstParty := []string{
		"assets/index.html", "assets/ipa-install.html", "assets/video-player.html",
		"assets/js/app.js", "assets/js/ipa-install.js", "assets/js/video-player.js",
		"assets/css/app.css", "assets/css/ipa-install.css", "assets/css/video-player.css",
	}
	loader := regexp.MustCompile(`(?i)(src|href)\s*=\s*"(https?:)?//`)
	fetcher := regexp.MustCompile(`(?i)url\(\s*['"]?(https?:)?//`)
	for _, name := range firstParty {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			// A plain hyperlink in the footer is fine, a loaded sub-resource is
			// not: only <link>/<script>/<img> style loads and css url() matter.
			if fetcher.MatchString(line) {
				t.Errorf("%s loads an external resource: %s", name, strings.TrimSpace(line))
			}
			if loader.MatchString(line) && !strings.Contains(line, "<a ") {
				t.Errorf("%s loads an external resource: %s", name, strings.TrimSpace(line))
			}
		}
	}
}
