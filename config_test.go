package main

import (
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
