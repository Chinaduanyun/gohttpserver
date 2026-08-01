package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// getLocalIP returns the non loopback local IP of the host
func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, address := range addrs {
		// check the address type and if it is not a loopback the display it
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return ""
}

var sizeUnits = []struct {
	suffix string
	mult   int64
}{
	{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"TIB", 1 << 40},
	{"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"TB", 1 << 40},
	{"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"T", 1 << 40},
	{"B", 1},
}

// parseHumanSize parses sizes like "1GB", "500MB", "1.5GiB", "1048576".
// KB/MB/GB/TB are binary multiples (1024 based), same as their *iB spelling.
// An empty string or "0" means "no limit" and returns 0.
func parseHumanSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	up := strings.ToUpper(s)
	mult := int64(1)
	for _, u := range sizeUnits {
		if strings.HasSuffix(up, u.suffix) {
			mult = u.mult
			up = strings.TrimSpace(strings.TrimSuffix(up, u.suffix))
			break
		}
	}
	if up == "" {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	v, err := strconv.ParseFloat(up, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if v < 0 {
		return 0, fmt.Errorf("size %q must not be negative", s)
	}
	return int64(v * float64(mult)), nil
}

// isPathWithin reports whether path is root itself or lives inside root.
// Both arguments should be cleaned (and ideally absolute) paths.
func isPathWithin(path, root string) bool {
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	if path == root {
		return true
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	// filepath.Rel on windows may return a path with the other separator
	return !strings.HasPrefix(filepath.ToSlash(rel), "../")
}

// pathHasPrefix reports whether p is dir itself or lives under dir. Both are
// slash separated paths relative to the served root, and an empty dir means
// "the root", which matches everything.
//
// It replaces filepath.HasPrefix, which is deprecated exactly because it does
// plain string prefix matching: dir "foo" used to also match "foobar/x", so
// directory sizes were over-counted and search results leaked across sibling
// directories with a common name prefix.
func pathHasPrefix(p, dir string) bool {
	dir = strings.Trim(filepath.ToSlash(dir), "/")
	if dir == "" || dir == "." {
		return true
	}
	p = strings.TrimPrefix(filepath.ToSlash(p), "/")
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// titleCase upper-cases the first letter of every word. It replaces
// strings.Title, deprecated since Go 1.18 because it mishandles some Unicode
// punctuation. Only used as an HTML template helper, so a few lines beat
// pulling in golang.org/x/text/cases.
func titleCase(s string) string {
	runes := []rune(s)
	startOfWord := true
	for i, r := range runes {
		if startOfWord {
			runes[i] = unicode.ToTitle(r)
		}
		startOfWord = !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}
	return string(runes)
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsDir()
}
