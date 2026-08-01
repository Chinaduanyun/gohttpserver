package main

import "testing"

func TestParseHumanSize(t *testing.T) {
	tests := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"", 0, false},
		{"0", 0, false},
		{"1024", 1024, false},
		{"1KB", 1 << 10, false},
		{"1kb", 1 << 10, false},
		{"500MB", 500 << 20, false},
		{"1GB", 1 << 30, false},
		{"1.5GiB", 1610612736, false},
		{" 2 TB ", 2 << 40, false},
		{"-1", 0, true},
		{"abc", 0, true},
		{"MB", 0, true},
	}
	for _, tc := range tests {
		got, err := parseHumanSize(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseHumanSize(%q) = %d, want an error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseHumanSize(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseHumanSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestIsPathWithin(t *testing.T) {
	tests := []struct {
		path string
		root string
		want bool
	}{
		{"/srv/pub", "/srv/pub", true},
		{"/srv/pub/a/b", "/srv/pub", true},
		{"/srv/pub/../pub/a", "/srv/pub", true},
		{"/srv/public", "/srv/pub", false}, // a common prefix is not containment
		{"/srv", "/srv/pub", false},
		{"/srv/pub/../../etc", "/srv/pub", false},
		{"/etc/passwd", "/srv/pub", false},
	}
	for _, tc := range tests {
		if got := isPathWithin(tc.path, tc.root); got != tc.want {
			t.Errorf("isPathWithin(%q, %q) = %v, want %v", tc.path, tc.root, got, tc.want)
		}
	}
}
