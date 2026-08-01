package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The tests in this file pin down the YAML parsing behaviour, because the
// project moved from the unmaintained github.com/go-yaml/yaml mirror to
// gopkg.in/yaml.v3 and the two libraries do not agree on every detail
// (field name matching, unknown keys, empty documents).

// ---------------------------------------------------------------------------
// .ghs.yml
// ---------------------------------------------------------------------------

func TestReadAccessConfParsesEveryField(t *testing.T) {
	root := t.TempDir()
	conf := `---
upload: false
delete: true
users:
- email: "legacy-field@example.com"
  upload: true
  delete: false
  token: tok-a
- upload: false
  delete: true
  token: tok-b
accessTables:
- regex: block\.file
  allow: false
- regex: visual\.file
  allow: true
`
	if err := os.WriteFile(filepath.Join(root, YAMLCONF), []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}

	s := NewHTTPStaticServer(root, true)
	ac := s.readAccessConf(root)

	if ac.Upload {
		t.Error("upload should be false")
	}
	if !ac.Delete {
		t.Error("delete should be true")
	}
	if len(ac.Users) != 2 {
		t.Fatalf("users = %d, want 2 (an unknown `email` key must be ignored, not fatal)", len(ac.Users))
	}
	if ac.Users[0].Token != "tok-a" || !ac.Users[0].Upload || ac.Users[0].Delete {
		t.Errorf("users[0] = %+v", ac.Users[0])
	}
	if ac.Users[1].Token != "tok-b" || ac.Users[1].Upload || !ac.Users[1].Delete {
		t.Errorf("users[1] = %+v", ac.Users[1])
	}

	// accessTables is a camelCase key: yaml.v3 matches struct tags verbatim, so
	// this is exactly the kind of thing that silently breaks on a library swap.
	if len(ac.AccessTables) != 2 {
		t.Fatalf("accessTables = %d, want 2", len(ac.AccessTables))
	}
	if ac.AccessTables[0].Regex != `block\.file` || ac.AccessTables[0].Allow {
		t.Errorf("accessTables[0] = %+v", ac.AccessTables[0])
	}
	if !ac.canAccess("visual.file") {
		t.Error("visual.file should be accessible")
	}
	if ac.canAccess("block.file") {
		t.Error("block.file should be blocked")
	}
}

func TestGhsConfUserTokenStillGrantsUpload(t *testing.T) {
	root := t.TempDir()
	conf := "upload: false\nusers:\n- upload: true\n  delete: true\n  token: tok-a\n"
	if err := os.WriteFile(filepath.Join(root, YAMLCONF), []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewHTTPStaticServer(root, true)

	// no token -> global rule (upload: false)
	ctype, body := multipartBody(t, nil, "anon.txt", "x")
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", ctype)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("anonymous upload = %d, want 403", rec.Code)
	}

	// with token -> per user rule
	ctype, body = multipartBody(t, nil, "withtoken.txt", "x")
	req = httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set(uploadTokenHeader, "tok-a")
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload with token = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	// and delete, which uses the same rule
	req = httptest.NewRequest(http.MethodDelete, "/withtoken.txt", nil)
	req.Header.Set(uploadTokenHeader, "tok-a")
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete with token = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "withtoken.txt")); !os.IsNotExist(err) {
		t.Error("file should have been deleted")
	}
}

func TestAccessTablesHideFilesFromListing(t *testing.T) {
	root := t.TempDir()
	conf := "upload: true\ndelete: true\naccessTables:\n- regex: block\\.file\n  allow: false\n"
	if err := os.WriteFile(filepath.Join(root, YAMLCONF), []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"block.file", "visual.file"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	s := NewHTTPStaticServer(root, true)

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?json=true", nil))
	var payload struct {
		Files []struct {
			Name string `json:"name"`
		} `json:"files"`
		Auth AuthInfo `json:"auth"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range payload.Files {
		seen[f.Name] = true
	}
	if seen["block.file"] {
		t.Error("block.file must not be listed")
	}
	if !seen["visual.file"] {
		t.Error("visual.file should be listed")
	}
	if !payload.Auth.Upload || !payload.Auth.Delete {
		t.Errorf("auth = %+v, want both true", payload.Auth)
	}
}

func TestReadAccessConfIsInheritedBySubdirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, YAMLCONF), []byte("upload: true\ndelete: true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	// A sub directory only overrides what it mentions.
	if err := os.WriteFile(filepath.Join(sub, YAMLCONF), []byte("delete: false\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NewHTTPStaticServer(root, true)
	ac := s.readAccessConf(sub)
	if !ac.Upload {
		t.Error("sub dir should inherit upload: true from the parent")
	}
	if ac.Delete {
		t.Error("sub dir should override delete to false")
	}
}

// ---------------------------------------------------------------------------
// --conf <file>
// ---------------------------------------------------------------------------

func TestParseFlagsReadsConfigFile(t *testing.T) {
	cfg, err := parseArgs([]string{"--conf", "testdata/config.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != ":4000" {
		t.Errorf("addr = %q, want \":4000\"", cfg.Addr)
	}
	if cfg.Title != "hello world" {
		t.Errorf("title = %q", cfg.Title)
	}
	if cfg.Theme != "green" {
		t.Errorf("theme = %q", cfg.Theme)
	}
	if !cfg.Debug || !cfg.XHeaders {
		t.Errorf("debug/xheaders = %v/%v, want true/true", cfg.Debug, cfg.XHeaders)
	}
	// Untouched keys keep their built-in defaults.
	if cfg.MaxUploadSize != "1GB" {
		t.Errorf("max-upload-size = %q, want the default 1GB", cfg.MaxUploadSize)
	}
}

// google-tracker-id was removed from Configure (the Google Analytics injection
// it fed is gone: the script has to be loaded from google-analytics.com, which
// both breaks the "no external resources" rule and is blocked by the CSP).
// Config files written for older versions still carry the key, so loading one
// must keep working. yaml.v3 ignores unknown keys unless KnownFields is set,
// and this test exists to make sure nobody turns that on by accident.
func TestConfigFileWithRemovedKeysStillLoads(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "legacy.yml")
	// Every key here is one a real pre-fork config could contain but the
	// current Configure no longer has a field for.
	body := `---
addr: ":4321"
title: "legacy config"
google-tracker-id: "UA-11111111-1"
openid-provider: "https://login.example.com"
oauth2-proxy: "https://oauth.example.com"
auth:
  type: http
  http:
    - "alice:secret"
  openid: "https://login.example.com"
`
	if err := os.WriteFile(conf, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := parseArgs([]string{"--conf", conf})
	if err != nil {
		t.Fatalf("a config file containing removed keys must still load, got: %v", err)
	}
	if cfg.Addr != ":4321" || cfg.Title != "legacy config" {
		t.Errorf("known keys did not survive: addr=%q title=%q", cfg.Addr, cfg.Title)
	}
	if len(cfg.Auth.HTTP) != 1 || cfg.Auth.HTTP[0] != "alice:secret" {
		t.Errorf("auth.http = %v, want [alice:secret]", cfg.Auth.HTTP)
	}
}

// The flag itself is gone, so passing it now fails loudly instead of being
// silently accepted as a no-op. Pinned so the behaviour is a deliberate choice
// and shows up in the upgrade notes rather than being discovered in production.
func TestRemovedGoogleTrackerFlagIsRejected(t *testing.T) {
	if _, err := parseArgs([]string{"--google-tracker-id", "UA-1"}); err == nil {
		t.Error("--google-tracker-id should be rejected as an unknown flag")
	}
}

func TestCommandLineWinsOverConfigFile(t *testing.T) {
	cfg, err := parseArgs([]string{"--conf", "testdata/config.yml", "--theme", "black", "--addr", ":9999"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Theme != "black" {
		t.Errorf("theme = %q, want the command line value", cfg.Theme)
	}
	if cfg.Addr != ":9999" {
		t.Errorf("addr = %q, want the command line value", cfg.Addr)
	}
	// ... while keys only present in the file still apply.
	if cfg.Title != "hello world" {
		t.Errorf("title = %q, want the config file value", cfg.Title)
	}
}

func TestParseFlagsHyphenatedAndRepeatedFlags(t *testing.T) {
	cfg, err := parseArgs([]string{
		"--root", "testdata",
		"--auth-type", "http",
		"--auth-http", "a:1",
		"--auth-http", "b:2",
		"--deep-path-max-depth", "3",
		"--max-upload-size", "10MB",
		"--follow-symlinks",
		"--readonly",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Root != "testdata" {
		t.Errorf("root = %q", cfg.Root)
	}
	if cfg.Auth.Type != "http" {
		t.Errorf("auth.type = %q", cfg.Auth.Type)
	}
	if len(cfg.Auth.HTTP) != 2 || cfg.Auth.HTTP[0] != "a:1" || cfg.Auth.HTTP[1] != "b:2" {
		t.Errorf("auth.http = %v", cfg.Auth.HTTP)
	}
	if cfg.DeepPathMaxDepth != 3 {
		t.Errorf("deep-path-max-depth = %d", cfg.DeepPathMaxDepth)
	}
	if cfg.MaxUploadSize != "10MB" {
		t.Errorf("max-upload-size = %q", cfg.MaxUploadSize)
	}
	if !cfg.FollowSymlinks || !cfg.ReadOnly {
		t.Errorf("follow-symlinks/readonly = %v/%v", cfg.FollowSymlinks, cfg.ReadOnly)
	}
}

func TestParseFlagsShortFlags(t *testing.T) {
	cfg, err := parseArgs([]string{"-r", "testdata", "-a", "127.0.0.1:1234"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Root != "testdata" || cfg.Addr != "127.0.0.1:1234" {
		t.Errorf("root/addr = %q/%q", cfg.Root, cfg.Addr)
	}
}

func TestParseFlagsRejectsUnknownFlagAndPositionalArgs(t *testing.T) {
	if _, err := parseArgs([]string{"--no-such-flag"}); err == nil {
		t.Error("an unknown flag should be an error")
	}
	if _, err := parseArgs([]string{"leftover"}); err == nil {
		t.Error("positional arguments should be an error")
	}
}

// ---------------------------------------------------------------------------
// --auth-http validation
// ---------------------------------------------------------------------------

func TestParseBasicAuthUsers(t *testing.T) {
	users, err := parseBasicAuthUsers([]string{"alice:secret", "bob:pass:with:colons"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 2 || users["alice"] != "secret" || users["bob"] != "pass:with:colons" {
		t.Errorf("users = %v", users)
	}
}

// An --auth-type http server with no usable user answers 401 to everything,
// which is impossible to diagnose from the outside. Refuse to start instead.
func TestParseBasicAuthUsersRejectsUnusableConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
	}{
		{"empty list", nil},
		{"no colon", []string{"alicesecret"}},
		{"empty user", []string{":secret"}},
		{"one good one bad", []string{"alice:secret", "bob"}},
		{"duplicate user", []string{"alice:secret", "alice:other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseBasicAuthUsers(tc.in); err == nil {
				t.Errorf("parseBasicAuthUsers(%q) = nil error, want an error", tc.in)
			}
		})
	}
}

// An empty password is legal (some setups use the user name as the only
// secret), but it must not silently drop the user.
func TestParseBasicAuthUsersAllowsEmptyPassword(t *testing.T) {
	users, err := parseBasicAuthUsers([]string{"alice:"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 1 || users["alice"] != "" {
		t.Errorf("users = %v", users)
	}
}

// multiBasicAuth replaced github.com/goji/httpauth; these tests pin the
// behaviour that replacement has to keep.
func TestMultiBasicAuth(t *testing.T) {
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})
	handler := multiBasicAuth(map[string]string{
		"alice": "secret",
		"bob":   "hunter2",
	})(next)

	for _, tc := range []struct {
		name       string
		setAuth    bool
		user, pass string
		wantStatus int
	}{
		{"correct credentials", true, "alice", "secret", http.StatusOK},
		{"second user", true, "bob", "hunter2", http.StatusOK},
		{"wrong password", true, "alice", "Secret", http.StatusUnauthorized},
		{"empty password", true, "alice", "", http.StatusUnauthorized},
		{"unknown user", true, "mallory", "secret", http.StatusUnauthorized},
		{"empty user", true, "", "", http.StatusUnauthorized},
		{"no Authorization header", false, "", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reached = false
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.setAuth {
				req.SetBasicAuth(tc.user, tc.pass)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)

			if recorder.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", recorder.Code, tc.wantStatus)
			}
			if want := tc.wantStatus == http.StatusOK; reached != want {
				t.Errorf("next handler reached = %v, want %v", reached, want)
			}
			if tc.wantStatus == http.StatusUnauthorized {
				if got := recorder.Header().Get("WWW-Authenticate"); got != `Basic realm="Restricted"` {
					t.Errorf("WWW-Authenticate = %q, want %q", got, `Basic realm="Restricted"`)
				}
			}
		})
	}
}

// A malformed Authorization header must be rejected, not panic.
func TestMultiBasicAuthMalformedHeader(t *testing.T) {
	handler := multiBasicAuth(map[string]string{"alice": "secret"})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("next handler must not be reached")
		}))

	for _, header := range []string{
		"Bearer sometoken",
		"Basic !!!not-base64!!!",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon-here")),
		"",
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status = %d, want 401", header, recorder.Code)
		}
	}
}

// ---------------------------------------------------------------------------
// --xheaders / proxyHeaders
// ---------------------------------------------------------------------------

// proxyHeaders replaced gorilla/handlers.ProxyHeaders. RemoteAddr has to keep
// its host:port shape, because remoteIP (and therefore the access log) runs
// net.SplitHostPort on it.
func TestProxyHeaders(t *testing.T) {
	for _, tc := range []struct {
		name       string
		headers    map[string]string
		remoteAddr string
		wantAddr   string
		wantIP     string
	}{
		{
			name:       "single X-Forwarded-For",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.7"},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "203.0.113.7:34567",
			wantIP:     "203.0.113.7",
		},
		{
			name:       "X-Forwarded-For chain uses the left-most entry",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.7, 10.0.0.2, 10.0.0.3"},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "203.0.113.7:34567",
			wantIP:     "203.0.113.7",
		},
		{
			name:       "IPv6 is bracketed so SplitHostPort still works",
			headers:    map[string]string{"X-Forwarded-For": "2001:db8::1, 10.0.0.2"},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "[2001:db8::1]:34567",
			wantIP:     "2001:db8::1",
		},
		{
			name:       "X-Forwarded-For entry carrying a port",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.7:1234"},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "203.0.113.7:34567",
			wantIP:     "203.0.113.7",
		},
		{
			name:       "IPv6 entry carrying a port",
			headers:    map[string]string{"X-Forwarded-For": "[2001:db8::1]:1234"},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "[2001:db8::1]:34567",
			wantIP:     "2001:db8::1",
		},
		{
			name:       "X-Real-IP is the fallback",
			headers:    map[string]string{"X-Real-IP": "203.0.113.9"},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "203.0.113.9:34567",
			wantIP:     "203.0.113.9",
		},
		{
			name: "a garbage X-Forwarded-For falls through to X-Real-IP",
			headers: map[string]string{
				"X-Forwarded-For": "not-an-ip",
				"X-Real-IP":       "203.0.113.9",
			},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "203.0.113.9:34567",
			wantIP:     "203.0.113.9",
		},
		{
			name: "garbage everywhere is ignored, RemoteAddr untouched",
			headers: map[string]string{
				"X-Forwarded-For": "evil\nlog line, 10.0.0.2",
				"X-Real-IP":       "; rm -rf /",
			},
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "10.0.0.1:34567",
			wantIP:     "10.0.0.1",
		},
		{
			name:       "no proxy headers at all",
			headers:    nil,
			remoteAddr: "10.0.0.1:34567",
			wantAddr:   "10.0.0.1:34567",
			wantIP:     "10.0.0.1",
		},
		{
			name:       "RemoteAddr without a port still ends up parsable",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.7"},
			remoteAddr: "@",
			wantAddr:   "203.0.113.7:0",
			wantIP:     "203.0.113.7",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotAddr, gotIP string
			handler := proxyHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAddr, gotIP = r.RemoteAddr, remoteIP(r)
			}))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)

			if gotAddr != tc.wantAddr {
				t.Errorf("RemoteAddr = %q, want %q", gotAddr, tc.wantAddr)
			}
			if gotIP != tc.wantIP {
				t.Errorf("remoteIP = %q, want %q", gotIP, tc.wantIP)
			}
		})
	}
}

// Without --xheaders the middleware is not installed at all, so a forged
// X-Forwarded-For cannot rewrite anything.
func TestProxyHeadersNotInstalledWithoutXHeaders(t *testing.T) {
	var gotIP string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotIP = remoteIP(r)
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:34567"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if gotIP != "10.0.0.1" {
		t.Errorf("remoteIP = %q, want the real peer 10.0.0.1", gotIP)
	}
}
