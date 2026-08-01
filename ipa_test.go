package main

import (
	"archive/zip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testInfoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.example.demo</string>
	<key>CFBundleVersion</key>
	<string>1.2.3</string>
	<key>CFBundleName</key>
	<string>Demo</string>
	<key>CFBundleDisplayName</key>
	<string>Demo App</string>
</dict>
</plist>
`

// writeFakeIPA builds the smallest zip that parseIPA accepts.
func writeFakeIPA(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	w, err := zw.Create("Payload/Demo.app/Info.plist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(testInfoPlist)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

// The plist library was swapped from the abandoned github.com/fork2fix/go-plist
// to the maintained howett.net/plist, so both directions are pinned here.
func TestParseIPAAndGenerateDownloadPlist(t *testing.T) {
	dir := t.TempDir()
	ipaPath := filepath.Join(dir, "demo.ipa")
	writeFakeIPA(t, ipaPath)

	info, err := parseIPA(ipaPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.CFBundleIdentifier != "com.example.demo" {
		t.Errorf("CFBundleIdentifier = %q", info.CFBundleIdentifier)
	}
	if info.CFBundleVersion != "1.2.3" {
		t.Errorf("CFBundleVersion = %q", info.CFBundleVersion)
	}
	if info.CFBundleName != "Demo" {
		t.Errorf("CFBundleName = %q", info.CFBundleName)
	}

	base := &url.URL{Scheme: "https", Host: "files.example.com"}
	data, err := generateDownloadPlist(base, "/apps/demo.ipa", info)
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{
		"<key>bundle-identifier</key>",
		"com.example.demo",
		"<string>1.2.3</string>",
		"software-package",
		"https://files.example.com/apps/demo.ipa",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("generated plist is missing %q:\n%s", want, out)
		}
	}
}
