package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// P0-1: Zip Slip
// ---------------------------------------------------------------------------

func writeZip(t *testing.T, path string, entries []zipEntry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	for _, e := range entries {
		method := zip.Deflate
		if e.store {
			method = zip.Store // much cheaper, used by the entry-count test
		}
		hdr := &zip.FileHeader{Name: e.name, Method: method}
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

type zipEntry struct {
	name  string
	body  string
	mode  os.FileMode
	store bool
}

// TestUnzipFileRejectsEscapingEntries is the regression test for the Zip Slip
// vulnerability: uploading a zip containing "../../x" used to write files
// anywhere the process could write, which is equivalent to remote code
// execution once it reaches ~/.ssh/authorized_keys or a systemd unit.
func TestUnzipFileRejectsEscapingEntries(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()

	dest := filepath.Join(base, "root", "sub")
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}

	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	writeZip(t, zipPath, []zipEntry{
		{name: "ok.txt", body: "harmless", mode: 0644},
		{name: "../escaped-one.txt", body: "zip slip", mode: 0644},
		{name: `..\escaped-win.txt`, body: "zip slip", mode: 0644},
		{name: "../../escaped-two.txt", body: "zip slip", mode: 0644},
		{name: "nested/../../escaped-three.txt", body: "zip slip", mode: 0644},
		{name: filepath.Join(outside, "absolute.txt"), body: "zip slip", mode: 0644},
		{name: "link.txt", body: "/etc/passwd", mode: os.ModeSymlink | 0777},
	})

	if err := unzipFile(zipPath, dest); err != nil {
		t.Fatalf("unzipFile returned error: %v", err)
	}

	// The harmless entry must still be extracted.
	if got, err := os.ReadFile(filepath.Join(dest, "ok.txt")); err != nil || string(got) != "harmless" {
		t.Fatalf("legit entry not extracted: %q, err=%v", got, err)
	}

	// Nothing may have been created outside dest.
	mustNotExist := []string{
		filepath.Join(base, "root", "escaped-one.txt"),
		filepath.Join(base, "root", "escaped-win.txt"),
		filepath.Join(base, "escaped-two.txt"),
		filepath.Join(base, "escaped-three.txt"),
		filepath.Join(outside, "absolute.txt"),
	}
	for _, p := range mustNotExist {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("zip slip: %s was created outside the destination", p)
		}
	}

	// The whole tree below dest must contain no symlink and no escaping name.
	err := filepath.Walk(dest, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			t.Errorf("symlink entry was materialized: %s", path)
		}
		if strings.Contains(info.Name(), "escaped") {
			t.Errorf("escaping entry landed inside dest: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Sanity: the parent directories gained nothing but our own tree.
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "root" {
		t.Errorf("unexpected entries next to the destination: %v", entries)
	}
}

func TestUnzipFileRejectsTooManyEntries(t *testing.T) {
	dest := t.TempDir()
	zipPath := filepath.Join(t.TempDir(), "bomb.zip")

	entries := make([]zipEntry, 0, maxUnzipEntries+1)
	for i := 0; i <= maxUnzipEntries; i++ {
		entries = append(entries, zipEntry{name: "f" + itoa(i), body: "x", mode: 0644, store: true})
	}
	writeZip(t, zipPath, entries)

	if err := unzipFile(zipPath, dest); err == nil {
		t.Fatal("expected unzipFile to reject an archive with too many entries")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

// ---------------------------------------------------------------------------
// P0-2: .ghs.yml upload token leaked to anonymous visitors
// ---------------------------------------------------------------------------

const testToken = "SUPER_SECRET_UPLOAD_TOKEN"

func newServerWithToken(t *testing.T) (*HTTPStaticServer, string) {
	t.Helper()
	root := t.TempDir()
	conf := "upload: false\ndelete: false\nusers:\n- token: " + testToken + "\n  upload: true\n  delete: true\n"
	if err := os.WriteFile(filepath.Join(root, YAMLCONF), []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	return NewHTTPStaticServer(root, true), root
}

func TestJSONListDoesNotLeakAccessConf(t *testing.T) {
	s, _ := newServerWithToken(t)

	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/?json=true", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}

	body := recorder.Body.String()
	if strings.Contains(body, testToken) {
		t.Fatalf("upload token leaked in directory listing: %s", body)
	}

	var payload struct {
		Files []map[string]interface{} `json:"files"`
		Auth  map[string]interface{}   `json:"auth"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Auth) != 2 {
		t.Fatalf("auth must expose exactly {upload, delete}, got %v", payload.Auth)
	}
	for _, key := range []string{"upload", "delete"} {
		if _, ok := payload.Auth[key]; !ok {
			t.Fatalf("auth is missing %q: %v", key, payload.Auth)
		}
	}
	for _, f := range payload.Files {
		if f["name"] == YAMLCONF {
			t.Fatalf("%s must not be listed", YAMLCONF)
		}
	}
}

func TestGhsConfIsNotReadableViaOpInfo(t *testing.T) {
	s, _ := newServerWithToken(t)

	for _, target := range []string{"/" + YAMLCONF, "/" + YAMLCONF + "?op=info", "/" + YAMLCONF + "?raw=true"} {
		recorder := httptest.NewRecorder()
		s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		if recorder.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403 (body: %s)", target, recorder.Code, recorder.Body.String())
		}
	}
}

// ---------------------------------------------------------------------------
// Token transport: header yes, request body yes, query string no
// ---------------------------------------------------------------------------

func multipartBody(t *testing.T, fields map[string]string, fileName, content string) (string, io.Reader) {
	t.Helper()
	buf := bytes.NewBuffer(nil)
	mw := multipart.NewWriter(buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if fileName != "" {
		fw, err := mw.CreateFormFile("file", fileName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf
}

func TestUploadTokenIsNotAcceptedFromQueryString(t *testing.T) {
	s, root := newServerWithToken(t)

	// Query string token: rejected (it would otherwise end up in access logs).
	ctype, body := multipartBody(t, nil, "viaquery.txt", "hello")
	req := httptest.NewRequest(http.MethodPost, "/?token="+testToken, body)
	req.Header.Set("Content-Type", ctype)
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Errorf("upload with ?token= = %d, want 403", recorder.Code)
	}
	if _, err := os.Stat(filepath.Join(root, "viaquery.txt")); err == nil {
		t.Error("upload with a query string token must not create a file")
	}

	// Header token: accepted.
	ctype, body = multipartBody(t, nil, "viaheader.txt", "hello")
	req = httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set(uploadTokenHeader, testToken)
	recorder = httptest.NewRecorder()
	s.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("upload with %s = %d, want 200 (body: %s)", uploadTokenHeader, recorder.Code, recorder.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "viaheader.txt")); err != nil {
		t.Errorf("upload with a header token should have created the file: %v", err)
	}

	// The success response must not disclose the server's absolute path.
	var resp map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if dest, _ := resp["destination"].(string); dest != "viaheader.txt" {
		t.Errorf("destination = %q, want a path relative to root", dest)
	}
}

func TestReadOnlyOverridesGhsConfToken(t *testing.T) {
	s, root := newServerWithToken(t)
	s.ReadOnly = true

	ctype, body := multipartBody(t, nil, "nope.txt", "hello")
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set(uploadTokenHeader, testToken)
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("upload in readonly mode = %d, want 403", recorder.Code)
	}
	if _, err := os.Stat(filepath.Join(root, "nope.txt")); err == nil {
		t.Error("readonly mode must not create files")
	}
}

// ---------------------------------------------------------------------------
// P1: upload size limit
// ---------------------------------------------------------------------------

func TestUploadOverMaxSizeReturns413(t *testing.T) {
	root := t.TempDir()
	s := NewHTTPStaticServer(root, true)
	s.Upload = true
	s.MaxUploadSize = 1024

	ctype, body := multipartBody(t, nil, "big.bin", strings.Repeat("A", 8192))
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", ctype)
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload = %d, want 413 (body: %s)", recorder.Code, recorder.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "big.bin")); err == nil {
		t.Error("oversized upload must not create a file")
	}

	// A small upload still works.
	ctype, body = multipartBody(t, nil, "small.bin", "tiny")
	req = httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", ctype)
	recorder = httptest.NewRecorder()
	s.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("small upload = %d, want 200 (body: %s)", recorder.Code, recorder.Body.String())
	}
}

// ---------------------------------------------------------------------------
// P1: path traversal and symlink escape
// ---------------------------------------------------------------------------

func TestPathTraversalIsBlocked(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("top secret"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewHTTPStaticServer(root, true)

	targets := []string{
		"/..%2f..%2fsecret.txt",
		"/../secret.txt",
		"/sub/../../secret.txt",
	}
	for _, target := range targets {
		recorder := httptest.NewRecorder()
		s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		if recorder.Code == http.StatusOK && strings.Contains(recorder.Body.String(), "top secret") {
			t.Errorf("GET %s leaked a file outside root", target)
		}
	}
}

func TestSymlinkEscapeIsBlocked(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("top secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "outdir")); err != nil {
		t.Fatal(err)
	}
	// An internal symlink stays usable.
	if err := os.WriteFile(filepath.Join(root, "inside.txt"), []byte("fine"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "inside.txt"), filepath.Join(root, "innerlink.txt")); err != nil {
		t.Fatal(err)
	}

	s := NewHTTPStaticServer(root, true)

	for _, target := range []string{"/leak.txt", "/outdir/?json=true", "/outdir/secret.txt"} {
		recorder := httptest.NewRecorder()
		s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		if recorder.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403 (body: %s)", target, recorder.Code, recorder.Body.String())
		}
		if strings.Contains(recorder.Body.String(), "top secret") {
			t.Errorf("GET %s leaked the file content", target)
		}
	}

	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/innerlink.txt", nil))
	if recorder.Code != http.StatusOK {
		t.Errorf("an internal symlink should still be served, got %d", recorder.Code)
	}

	// Escaping symlinks must not even show up in the listing.
	recorder = httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/?json=true", nil))
	body := recorder.Body.String()
	if strings.Contains(body, "leak.txt") || strings.Contains(body, "outdir") {
		t.Errorf("escaping symlinks must be hidden from the listing: %s", body)
	}
	if !strings.Contains(body, "innerlink.txt") {
		t.Errorf("internal symlink disappeared from the listing: %s", body)
	}

	// With --follow-symlinks the old behaviour is available again.
	s.FollowSymlinks = true
	recorder = httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/leak.txt", nil))
	if recorder.Code != http.StatusOK {
		t.Errorf("--follow-symlinks should allow the read, got %d", recorder.Code)
	}
}

// ---------------------------------------------------------------------------
// P1: deleting the root itself
// ---------------------------------------------------------------------------

func TestDeleteRootIsForbidden(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewHTTPStaticServer(root, true)
	s.Delete = true

	for _, target := range []string{"/", ""} {
		recorder := httptest.NewRecorder()
		s.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, "/"+strings.TrimPrefix(target, "/"), nil))
		if recorder.Code != http.StatusForbidden {
			t.Errorf("DELETE %q = %d, want 403", target, recorder.Code)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "keep.txt")); err != nil {
		t.Fatalf("root content was destroyed: %v", err)
	}

	// Deleting a file inside root still works.
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, "/keep.txt", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("DELETE /keep.txt = %d, want 200", recorder.Code)
	}
}

// ---------------------------------------------------------------------------
// Response headers
// ---------------------------------------------------------------------------

func TestSecurityHeadersAndDisposition(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "page.html"), []byte("<script>alert(1)</script>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "photo.png"), []byte("not really a png"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewHTTPStaticServer(root, true)

	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/page.html", nil))
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"X-Frame-Options":        "DENY",
	} {
		if got := recorder.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if cd := recorder.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Errorf("uploaded html must be forced to download, Content-Disposition = %q", cd)
	}

	recorder = httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/photo.png", nil))
	if cd := recorder.Header().Get("Content-Disposition"); cd != "" {
		t.Errorf("images should stay inline, Content-Disposition = %q", cd)
	}
}

// Text and source files are readable in the browser again, but only ever as
// text/plain: a .go file whose *content* is HTML must not be sniffed into
// text/html, which would turn an upload into stored XSS.
func TestTextFilesServedInlineAsPlainText(t *testing.T) {
	root := t.TempDir()
	const htmlPayload = "<html><script>alert(1)</script></html>"
	files := map[string]string{
		"evil.go":      htmlPayload,
		"data.json":    `{"a":1}`,
		"Dockerfile":   "FROM scratch\n",
		"Makefile":     "all:\n\techo hi\n",
		"LICENSE":      "MIT\n",
		".gitignore":   "*.o\n",
		"deploy.sh":    "#!/bin/sh\necho hi\n",
		"schema.sql":   "select 1;\n",
		"conf.yaml":    "a: 1\n",
		"app.py":       htmlPayload,
		"notes.diff":   "--- a\n+++ b\n",
		"page.html":    htmlPayload,
		"drawing.svg":  `<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>`,
		"feed.xml":     "<rss></rss>",
		"archive.tar":  "junk",
		"unknown.zzz":  htmlPayload,
		"photo.png":    "not really a png",
		"readme.txt":   "hello",
		"CHANGELOG.md": "# hi",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	s := NewHTTPStaticServer(root, true)

	const plain = "text/plain; charset=utf-8"
	for _, tc := range []struct {
		name           string
		wantAttachment bool
		wantType       string // "" means "do not check"
	}{
		// text/code: inline, pinned to text/plain
		{"evil.go", false, plain},
		{"app.py", false, plain},
		{"data.json", false, plain},
		{"Dockerfile", false, plain},
		{"Makefile", false, plain},
		{"LICENSE", false, plain},
		{".gitignore", false, plain},
		{"deploy.sh", false, plain},
		{"schema.sql", false, plain},
		{"conf.yaml", false, plain},
		{"notes.diff", false, plain},
		// active content and unknown types: still forced to download
		{"page.html", true, ""},
		{"drawing.svg", true, ""},
		{"feed.xml", true, ""},
		{"archive.tar", true, ""},
		{"unknown.zzz", true, ""},
		// pre-existing inline list keeps its own types
		{"photo.png", false, "image/png"},
		{"readme.txt", false, plain},
		{"CHANGELOG.md", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/"+tc.name, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET /%s = %d, want 200", tc.name, recorder.Code)
			}
			cd := recorder.Header().Get("Content-Disposition")
			gotAttachment := strings.HasPrefix(cd, "attachment")
			if gotAttachment != tc.wantAttachment {
				t.Errorf("Content-Disposition = %q, want attachment = %v", cd, tc.wantAttachment)
			}
			ct := recorder.Header().Get("Content-Type")
			// Anything rendered in place must never be typed as HTML. (An
			// attachment may still be sniffed into text/html by ServeFile - the
			// download disposition is what stops it from executing there.)
			if !tc.wantAttachment && strings.Contains(strings.ToLower(ct), "html") {
				t.Errorf("Content-Type = %q, an inline file must never be typed as HTML", ct)
			}
			if tc.wantType != "" && ct != tc.wantType {
				t.Errorf("Content-Type = %q, want %q", ct, tc.wantType)
			}
			if !tc.wantAttachment && recorder.Body.String() != files[tc.name] {
				t.Errorf("body = %q, want %q", recorder.Body.String(), files[tc.name])
			}
		})
	}
}

// ?download=true overrides the inline decision for every type.
func TestDownloadParamForcesAttachment(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewHTTPStaticServer(root, true)

	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/main.go?download=true", nil))
	if cd := recorder.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Errorf("?download=true must force a download, Content-Disposition = %q", cd)
	}
}

func TestDispositionFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		want disposition
	}{
		{"a.PNG", dispositionInline},
		{"a.Go", dispositionText},
		{"sub/dir/DOCKERFILE", dispositionText},
		{"Dockerfile.dev", dispositionAttachment}, // ".dev" is not a text ext
		{"noextension", dispositionAttachment},
		{"a.html", dispositionAttachment},
		{"a.xhtml", dispositionAttachment},
		{"a.xsl", dispositionAttachment},
		{"", dispositionAttachment},
	} {
		if got := dispositionFor(tc.name); got != tc.want {
			t.Errorf("dispositionFor(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// P1-9: the access log must not record secrets
// ---------------------------------------------------------------------------

func TestSanitizeURIRedactsToken(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"/pub/file.txt", "/pub/file.txt"},
		{"/pub/?json=true", "/pub/?json=true"},
		{"/?token=SECRET", "/?token=REDACTED"},
		{"/?TOKEN=SECRET", "/?TOKEN=REDACTED"},
		{"/?json=true&token=SECRET", "/?json=true&token=REDACTED"},
	} {
		if got := sanitizeURI(tc.in); got != tc.want {
			t.Errorf("sanitizeURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(sanitizeURI(tc.in), "SECRET") {
			t.Errorf("sanitizeURI(%q) leaked the token", tc.in)
		}
	}
}

func TestAccessLogRecordsStatusAndHidesToken(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(old)
		log.SetFlags(oldFlags)
	}()

	h := accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	req := httptest.NewRequest(http.MethodGet, "/secret/file?token=SECRET", nil)
	req.RemoteAddr = "10.1.2.3:54321"
	h.ServeHTTP(httptest.NewRecorder(), req)

	line := buf.String()
	if strings.Contains(line, "SECRET") {
		t.Errorf("access log leaked the token: %s", line)
	}
	for _, want := range []string{"10.1.2.3", "GET", "403", "/secret/file"} {
		if !strings.Contains(line, want) {
			t.Errorf("access log line %q is missing %q", line, want)
		}
	}
}

func TestAccessLogDefaultsToStatus200(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(old)
		log.SetFlags(oldFlags)
	}()

	h := accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello")) //nolint:errcheck
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(buf.String(), " 200 ") {
		t.Errorf("a plain Write should be logged as 200, got %q", buf.String())
	}
}

// ---------------------------------------------------------------------------
// unzip: file permissions
// ---------------------------------------------------------------------------

// effectiveUmask figures out what the process umask strips, so the assertions
// below do not depend on the environment they run in.
func effectiveUmask(t *testing.T) os.FileMode {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "probe")
	f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0777)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	info, err := os.Stat(probe)
	if err != nil {
		t.Fatal(err)
	}
	return 0777 &^ info.Mode().Perm()
}

func TestUnzipFilePermissions(t *testing.T) {
	umask := effectiveUmask(t)

	dir := t.TempDir()
	zipPath := filepath.Join(dir, "modes.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	add := func(name string, setMode bool, mode os.FileMode) {
		hdr := &zip.FileHeader{Name: name, Method: zip.Store}
		if setMode {
			hdr.SetMode(mode)
		} else {
			// A unix created entry that records no permission bits at all,
			// which is what some writers produce.
			hdr.CreatorVersion = 3 << 8
			hdr.ExternalAttrs = 0
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	add("plain.txt", true, 0644)
	add("script.sh", true, 0777)
	add("group-writable.txt", true, 0666)
	add("readonly.txt", true, 0444)
	add("nomode.txt", false, 0)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()

	dest := filepath.Join(dir, "out")
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	if err := unzipFile(zipPath, dest); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]os.FileMode{
		"plain.txt": 0644,
		// setuid/setgid/sticky and group/other write are always dropped
		"script.sh":          0755,
		"group-writable.txt": 0644,
		"readonly.txt":       0444,
		// no mode recorded at all -> a sane default, NOT owner-only 0600
		"nomode.txt": 0644,
	} {
		info, err := os.Stat(filepath.Join(dest, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := info.Mode().Perm(); got != want&^umask {
			t.Errorf("%s mode = %04o, want %04o", name, got, want&^umask)
		}
	}
}
