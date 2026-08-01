package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestReadmePreviewShowdownDisablesHTML(t *testing.T) {
	data, err := os.ReadFile("assets/js/index.js")
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(data), "noHTML: true") {
		t.Fatal("showdown converter must disable raw HTML passthrough with noHTML: true")
	}
}

func TestReadmePreviewTemplateEscapesContent(t *testing.T) {
	data, err := os.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	template := string(data)

	if strings.Contains(template, "{{{preview.contentHTML") || strings.Contains(template, "{{{ preview.contentHTML") {
		t.Fatal("README preview must not use Vue raw-HTML triple curly interpolation")
	}
	if !strings.Contains(template, "{{ preview.contentHTML }}") {
		t.Fatal("README preview must use escaped Vue double curly interpolation")
	}
}

// ---------------------------------------------------------------------------
// --prefix
//
// The server is typically exposed through a reverse proxy, quite possibly on a
// sub path. The internal /-/ routes used to be unreachable in that setup: the
// inner mux was handed the full path including the prefix, so none of them
// matched and the request silently fell through to the file handler.
// ---------------------------------------------------------------------------

func newPrefixedServer(t *testing.T) (*HTTPStaticServer, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.mp4"), []byte("fake video"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hi there"), 0644); err != nil {
		t.Fatal(err)
	}
	writeFakeIPA(t, filepath.Join(root, "demo.ipa"))

	s := NewHTTPStaticServer(root, true)
	s.Prefix = "/foo"
	s.Upload = true
	s.Delete = true
	return s, root
}

func TestPrefixInternalRoutes(t *testing.T) {
	s, _ := newPrefixedServer(t)

	tests := []struct {
		name     string
		target   string
		contains string
	}{
		{"video player", "https://example.com/foo/-/video-player/a.mp4", "https://example.com/foo/a.mp4"},
		{"ipa plist", "https://example.com/foo/-/ipa/plist/demo.ipa", "https://example.com/foo/demo.ipa"},
		{"ipa link", "https://example.com/foo/-/ipa/link/demo.ipa", "/foo/-/ipa/plist/demo.ipa"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200 (body: %s)", tc.target, rec.Code, rec.Body.String())
			}
			// html/template escapes "/" as "\/" inside JS string literals.
			body := strings.ReplaceAll(rec.Body.String(), `\/`, "/")
			if !strings.Contains(body, tc.contains) {
				t.Errorf("GET %s: response does not contain %q\n%s", tc.target, tc.contains, body)
			}
		})
	}
}

func TestPrefixNormalRoutes(t *testing.T) {
	s, root := newPrefixedServer(t)

	// directory listing
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/foo/?json=true", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("listing = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "hello.txt") {
		t.Errorf("listing does not contain hello.txt: %s", rec.Body.String())
	}

	// raw file
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/foo/hello.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "hi there" {
		t.Fatalf("file = %d %q", rec.Code, rec.Body.String())
	}

	// upload
	ctype, body := multipartBody(t, nil, "uploaded.txt", "content")
	req := httptest.NewRequest(http.MethodPost, "/foo/", body)
	req.Header.Set("Content-Type", ctype)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload = %d (%s)", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "uploaded.txt")); err != nil {
		t.Errorf("upload under a prefix should land in the root: %v", err)
	}

	// delete
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/foo/uploaded.txt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete = %d (%s)", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "uploaded.txt")); !os.IsNotExist(err) {
		t.Error("file should be gone")
	}
}

func TestPrefixStillBlocksTraversal(t *testing.T) {
	s, _ := newPrefixedServer(t)
	for _, target := range []string{
		"/foo/../../etc/passwd",
		"/foo/..%2f..%2fetc%2fpasswd",
		"/foo/a/../../../../etc/passwd",
	} {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "root:") {
			t.Errorf("GET %s leaked /etc/passwd", target)
		}
	}
}
