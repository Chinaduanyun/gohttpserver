package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"regexp"

	"github.com/gorilla/mux"
	"github.com/shogo82148/androidbinary/apk"
	"gopkg.in/yaml.v3"
)

const YAMLCONF = ".ghs.yml"

// contentSecurityPolicy no longer needs 'unsafe-inline': every page served from
// assets/ loads its JavaScript and CSS from separate files, and the values the
// server injects (title, theme, plist link, ...) travel through data-*
// attributes instead of an inline <script>. Dropping 'unsafe-inline' is what
// makes the CSP an actual XSS mitigation rather than decoration.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; media-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'"

type ApkInfo struct {
	PackageName  string `json:"packageName"`
	MainActivity string `json:"mainActivity"`
	Version      struct {
		Code int    `json:"code"`
		Name string `json:"name"`
	} `json:"version"`
}

type IndexFileItem struct {
	Path string
	Info os.FileInfo
}

// dirSizeCacheTTL bounds how long a computed directory size stays valid.
// Without it the cache was never invalidated (stale forever) and never pruned
// (unbounded memory growth).
const dirSizeCacheTTL = 5 * time.Minute

type dirSizeEntry struct {
	size     int64
	cachedAt time.Time
}

type Directory struct {
	size  map[string]dirSizeEntry
	mutex *sync.RWMutex
}

func (d *Directory) get(dir string) (int64, bool) {
	d.mutex.RLock()
	entry, ok := d.size[dir]
	d.mutex.RUnlock()
	if !ok || time.Since(entry.cachedAt) > dirSizeCacheTTL {
		return 0, false
	}
	return entry.size, true
}

func (d *Directory) set(dir string, size int64) {
	d.mutex.Lock()
	d.size[dir] = dirSizeEntry{size: size, cachedAt: time.Now()}
	d.mutex.Unlock()
}

func (d *Directory) clear() {
	d.mutex.Lock()
	d.size = make(map[string]dirSizeEntry)
	d.mutex.Unlock()
}

type HTTPStaticServer struct {
	Root             string
	Prefix           string
	Upload           bool
	Delete           bool
	Title            string
	Theme            string
	PlistProxy       string
	GoogleTrackerID  string
	DeepPathMaxDepth int
	NoIndex          bool
	MaxUploadSize    int64 // 0 means unlimited
	FollowSymlinks   bool
	// ReadOnly forces upload and delete off, overriding both the command line
	// flags and any .ghs.yml in the tree.
	ReadOnly bool
	// XHeaders mirrors the --xheaders flag: only then are X-Forwarded-* headers
	// trusted, because without a reverse proxy in front they are client input.
	XHeaders bool
	// RootReal is Root with all symlinks resolved; it is the reference used to
	// decide whether a resolved request path escaped the served directory.
	RootReal string

	// indexes holds []IndexFileItem. The background indexer replaces the whole
	// slice every 10 minutes while handlers read it, so access goes through
	// atomic.Value instead of a plain field (this used to be a data race).
	indexes atomic.Value
	m       *mux.Router
	bufPool sync.Pool // use sync.Pool caching buf to reduce gc ratio
}

func (s *HTTPStaticServer) getIndexes() []IndexFileItem {
	indexes, _ := s.indexes.Load().([]IndexFileItem)
	return indexes
}

func NewHTTPStaticServer(root string, noIndex bool) *HTTPStaticServer {
	root = filepath.ToSlash(filepath.Clean(root))
	if !strings.HasSuffix(root, "/") {
		root = root + "/"
	}
	log.Printf("root path: %s\n", root)

	// The root itself is allowed to be a symlink; resolve it once so that
	// containment checks compare like with like.
	rootReal, err := filepath.EvalSymlinks(filepath.Clean(root))
	if err != nil {
		log.Printf("WARN: cannot resolve root %s: %v", strconv.Quote(root), err)
		rootReal = filepath.Clean(root)
	}

	m := mux.NewRouter()
	s := &HTTPStaticServer{
		Root:     root,
		RootReal: rootReal,
		Theme:    "black",
		m:        m,
		bufPool: sync.Pool{
			// A pointer, not a plain slice: putting a slice back into a
			// sync.Pool allocates a fresh interface header every time.
			New: func() any { b := make([]byte, 32*1024); return &b },
		},
		NoIndex: noIndex,
	}

	if !noIndex {
		go func() {
			time.Sleep(1 * time.Second)
			for {
				startTime := time.Now()
				log.Println("Started making search index")
				if err := s.makeIndex(); err != nil {
					log.Printf("WARN: search index: %v", err)
				}
				log.Printf("Completed search index in %v", time.Since(startTime))
				time.Sleep(time.Minute * 10)
			}
		}()
	}

	// routers for Apple *.ipa
	m.HandleFunc("/-/ipa/plist/{path:.*}", s.hPlist)
	m.HandleFunc("/-/ipa/link/{path:.*}", s.hIpaLink)
	m.HandleFunc("/-/video-player/{path:.*}", s.hVideoPlayer)

	m.HandleFunc("/{path:.*}", s.hIndex).Methods("GET", "HEAD")
	m.HandleFunc("/{path:.*}", s.hUploadOrMkdir).Methods("POST")
	m.HandleFunc("/{path:.*}", s.hDelete).Methods("DELETE")
	return s
}

func (s *HTTPStaticServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Defense-in-depth for uploaded content and README previews.
	header := w.Header()
	header.Set("Content-Security-Policy", contentSecurityPolicy)
	// Without nosniff a browser may sniff an uploaded file as HTML/SVG and run
	// it as active content in this origin.
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Frame-Options", "DENY")

	// --prefix is stripped once, here, so that every route below can be written
	// against prefix free paths. Without this the internal routes
	// (/-/video-player/, /-/ipa/plist/, /-/ipa/link/) never matched when the
	// server was mounted on a sub path, and silently fell through to the file
	// handler as if "-/video-player/x.mp4" were a file name.
	if s.Prefix != "" {
		http.StripPrefix(s.Prefix, s.m).ServeHTTP(w, r)
		return
	}
	s.m.ServeHTTP(w, r)
}

// urlPath turns an internal, prefix free path into one a browser can request,
// ie it puts --prefix back on.
func (s *HTTPStaticServer) urlPath(path string) string {
	return s.Prefix + "/" + strings.TrimPrefix(path, "/")
}

// inlineContentExts are the extensions we are willing to let the browser render
// in place, with the Content-Type http.ServeFile derives from the extension.
//
// Note the deliberate omissions: .html/.htm/.xhtml/.svg/.xml/.xsl are active
// content and must never be rendered in this origin.
var inlineContentExts = map[string]bool{
	// images (svg excluded on purpose: it can carry scripts)
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".bmp": true, ".ico": true, ".avif": true, ".tiff": true,
	// video / audio - the built-in player streams these from their raw URL,
	// an attachment disposition would break playback
	".mp4": true, ".webm": true, ".ogv": true, ".mov": true, ".m4v": true,
	".mkv": true, ".avi": true,
	".mp3": true, ".wav": true, ".ogg": true, ".oga": true, ".m4a": true,
	".flac": true, ".aac": true,
	// plain text
	".txt": true, ".md": true, ".log": true,
	// pdf renders in the browser's sandboxed viewer
	".pdf": true,
}

// textContentExts are source/config/data files a human opens to *read*. They are
// served inline too, but only ever as text/plain (see dispositionText): if we
// left the type up to http.ServeFile it would fall back to content sniffing for
// every extension mime.TypeByExtension does not know, and an uploaded "x.go"
// starting with "<html>" would come back as text/html - i.e. exactly the stored
// XSS the attachment rule exists to prevent. nosniff does not help here, it only
// constrains the browser, not a Content-Type the server itself declares.
var textContentExts = map[string]bool{
	// go / c family / jvm / other compiled languages
	".go": true, ".mod": true, ".sum": true, ".c": true, ".h": true,
	".cc": true, ".cpp": true, ".cxx": true, ".hpp": true, ".hh": true,
	".java": true, ".kt": true, ".scala": true, ".rs": true, ".swift": true,
	".m": true, ".cs": true, ".zig": true,
	// scripting languages
	".py": true, ".pyi": true, ".rb": true, ".php": true, ".pl": true,
	".lua": true, ".sh": true, ".bash": true, ".zsh": true, ".fish": true,
	".ps1": true, ".bat": true, ".cmd": true, ".r": true, ".tcl": true,
	// js/ts/css: served as text/plain, so a <script src=...> or <link rel=
	// stylesheet> pointing here is refused by the browser (nosniff), while a
	// human can still read the source
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true,
	".tsx": true, ".css": true, ".scss": true, ".less": true,
	// data / config (xml family stays out: it is active content)
	".json": true, ".jsonl": true, ".yaml": true, ".yml": true, ".toml": true,
	".ini": true, ".conf": true, ".cfg": true, ".properties": true,
	".env": true, ".csv": true, ".tsv": true, ".sql": true,
	// build systems
	".mk": true, ".cmake": true, ".gradle": true, ".bazel": true, ".bzl": true,
	// patches, dotfiles and other extension-only names
	".diff": true, ".patch": true,
	".gitignore": true, ".gitattributes": true, ".gitmodules": true,
	".dockerignore": true, ".editorconfig": true, ".npmrc": true,
	".rst": true, ".tex": true, ".adoc": true, ".org": true,
}

// textContentNames covers the well known extension-less files. Matched on the
// lower-cased base name.
var textContentNames = map[string]bool{
	"dockerfile": true, "makefile": true, "gnumakefile": true,
	"license": true, "licence": true, "copying": true,
	"readme": true, "changelog": true, "authors": true, "notice": true,
	"vagrantfile": true, "jenkinsfile": true, "procfile": true,
}

// disposition describes how a raw file download is returned to the browser.
type disposition int

const (
	// dispositionAttachment forces a download. The default for anything we do
	// not positively recognise, including .html/.svg/.xml and every unknown
	// extension.
	dispositionAttachment disposition = iota
	// dispositionInline renders in place with the type ServeFile picks.
	dispositionInline
	// dispositionText renders in place, pinned to text/plain; charset=utf-8.
	dispositionText
)

// dispositionFor decides how the named file is served. Extensions and base
// names are matched case-insensitively.
func dispositionFor(name string) disposition {
	base := strings.ToLower(filepath.Base(filepath.FromSlash(name)))
	ext := filepath.Ext(base)
	switch {
	case inlineContentExts[ext]:
		return dispositionInline
	case textContentExts[ext]:
		return dispositionText
	case ext == "" && textContentNames[base]:
		return dispositionText
	default:
		return dispositionAttachment
	}
}

var errOutsideRoot = errors.New("resolved path is outside of the server root")

// checkWithinRoot resolves every symlink component of path and verifies the
// result still lives inside the (itself symlink-resolved) server root.
//
// If path does not exist yet (upload / mkdir targets), the deepest existing
// ancestor is checked instead - that is enough, because a non-existing leaf
// cannot be a symlink.
func (s *HTTPStaticServer) checkWithinRoot(path string) error {
	if s.FollowSymlinks {
		return nil
	}
	p := filepath.Clean(path)
	for {
		resolved, err := filepath.EvalSymlinks(p)
		if err == nil {
			if !isPathWithin(resolved, s.RootReal) {
				return errOutsideRoot
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return errOutsideRoot
		}
		p = parent
	}
}

// safeRealPath is the single entry point every handler must use instead of
// getRealPath. It returns ok=false (and has already written a 403) when the
// request resolves outside the server root through a symlink.
func (s *HTTPStaticServer) safeRealPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	realPath := s.getRealPath(r)
	// Lexical containment check, always on (even with --follow-symlinks).
	// It also covers the --prefix case: filepath.Rel(prefix, path) can produce
	// a "../.." result when the request path does not actually start with the
	// prefix, which would otherwise escape the root.
	if !isPathWithin(realPath, s.Root) {
		log.Printf("reject path %s: outside of root", strconv.Quote(realPath))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return "", false
	}
	if err := s.checkWithinRoot(realPath); err != nil {
		log.Printf("reject path %s: %v", strconv.Quote(realPath), err)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return "", false
	}
	return realPath, true
}

// relativeToRoot turns an on-disk path into a path relative to the served root,
// so that responses never disclose the server's directory layout.
func (s *HTTPStaticServer) relativeToRoot(path string) string {
	rel, err := filepath.Rel(s.Root, path)
	if err != nil {
		return filepath.Base(path)
	}
	return filepath.ToSlash(rel)
}

// getRealPath maps the request path onto disk. The result uses "/" separators.
//
// ServeHTTP has already stripped --prefix, so the path is relative to the
// served root. Clean() with a leading "/" collapses any "..", and safeRealPath
// re-checks containment afterwards.
func (s *HTTPStaticServer) getRealPath(r *http.Request) string {
	path := mux.Vars(r)["path"]
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = filepath.Clean(path) // prevent .. for safe issues
	realPath := filepath.Join(s.Root, path)
	return filepath.ToSlash(realPath)
}

func (s *HTTPStaticServer) hIndex(w http.ResponseWriter, r *http.Request) {
	path := mux.Vars(r)["path"]
	realPath, ok := s.safeRealPath(w, r)
	if !ok {
		return
	}
	// Guard .ghs.yml here, before dispatching: the old check only covered the
	// raw download branch, so `?op=info` could still probe its existence/size.
	if filepath.Base(realPath) == YAMLCONF && !s.readAccessConf(realPath).Delete {
		http.Error(w, "Security warning, not allowed to read", http.StatusForbidden)
		return
	}
	if r.FormValue("json") == "true" {
		s.hJSONList(w, r)
		return
	}

	if r.FormValue("op") == "info" {
		s.hInfo(w, r)
		return
	}

	if r.FormValue("op") == "archive" {
		s.hZip(w, r)
		return
	}

	log.Println("GET", path, realPath)
	if r.FormValue("raw") == "false" || isDir(realPath) {
		if r.Method == "HEAD" {
			return
		}
		renderHTML(w, "assets/index.html", s)
	} else {
		// Anything we do not positively recognise is forced to download, so that
		// an uploaded .html/.svg/.xml can never execute in this origin.
		switch d := dispositionFor(path); {
		case r.FormValue("download") == "true", d == dispositionAttachment:
			w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(filepath.Base(path)))
		case d == dispositionText:
			// Pin the type *before* ServeFile: with Content-Type already set it
			// skips its own sniffing, which would otherwise happily label a .go
			// file that starts with "<html>" as text/html.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		http.ServeFile(w, r, realPath)
	}
}

func (s *HTTPStaticServer) hDelete(w http.ResponseWriter, req *http.Request) {
	path := mux.Vars(req)["path"]
	realPath, ok := s.safeRealPath(w, req)
	if !ok {
		return
	}
	// Never allow wiping the served directory itself: a single DELETE / used to
	// empty the whole root.
	if filepath.Clean(realPath) == filepath.Clean(s.Root) {
		http.Error(w, "Delete forbidden: cannot delete the root directory", http.StatusForbidden)
		return
	}

	auth := s.readAccessConf(realPath)
	if !auth.canDelete(req) {
		http.Error(w, "Delete forbidden", http.StatusForbidden)
		return
	}

	err := os.RemoveAll(realPath)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			http.Error(w, pathErr.Op+" "+path+": "+pathErr.Err.Error(), 500)
		} else {
			http.Error(w, err.Error(), 500)
		}
		return
	}
	w.Write([]byte("Success"))
}

// uploadMaxMemory mirrors net/http's defaultMaxMemory: how much of a multipart
// body is buffered in RAM before spilling to temp files.
const uploadMaxMemory = 32 << 20

func (s *HTTPStaticServer) hUploadOrMkdir(w http.ResponseWriter, req *http.Request) {
	dirpath, ok := s.safeRealPath(w, req)
	if !ok {
		return
	}

	if s.MaxUploadSize > 0 {
		req.Body = http.MaxBytesReader(w, req.Body, s.MaxUploadSize)
	}
	// Parse the body up front so that an oversized upload is reported as a clean
	// 413 instead of surfacing later as a confusing 403 (empty token) or 500.
	if err := req.ParseMultipartForm(uploadMaxMemory); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, fmt.Sprintf("Upload too large, max %d bytes", s.MaxUploadSize), http.StatusRequestEntityTooLarge)
			return
		}
		// Any other error (most commonly ErrNotMultipart for a plain mkdir POST)
		// is handled by the normal flow below.
	}

	// check auth
	auth := s.readAccessConf(dirpath)
	if !auth.canUpload(req) {
		http.Error(w, "Upload forbidden", http.StatusForbidden)
		return
	}

	file, header, err := req.FormFile("file")

	if _, err := os.Stat(dirpath); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dirpath, 0755); err != nil {
			log.Println("Create directory:", err)
			http.Error(w, "Directory create "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if file == nil { // only mkdir
		w.Header().Set("Content-Type", "application/json;charset=utf-8")
		writeJSON(w, map[string]any{
			"success":     true,
			"destination": s.relativeToRoot(dirpath),
		})
		return
	}

	if err != nil {
		log.Println("Parse form file:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() {
		file.Close()
		// Seen from go source code, req.MultipartForm not nil after call FormFile(..)
		if err := req.MultipartForm.RemoveAll(); err != nil {
			log.Printf("WARN: remove multipart temp files: %v", err)
		}
	}()

	filename := req.FormValue("filename")
	if filename == "" {
		filename = header.Filename
	}
	if err := checkFilename(filename); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	dstPath := filepath.Join(dirpath, filename)

	var copyErr error
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		log.Println("Create file:", err)
		http.Error(w, "File create "+err.Error(), http.StatusInternalServerError)
		return
	}

	buf := s.bufPool.Get().(*[]byte)
	defer s.bufPool.Put(buf)
	_, copyErr = io.CopyBuffer(dst, file, *buf)
	dst.Close()
	if copyErr != nil {
		log.Println("Handle upload file:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=utf-8")

	if req.FormValue("unzip") == "true" {
		err = unzipFile(dstPath, dirpath)
		os.Remove(dstPath)
		message := "success"
		if err != nil {
			message = err.Error()
		}
		writeJSON(w, map[string]any{
			"success":     err == nil,
			"description": message,
		})
		return
	}

	writeJSON(w, map[string]any{
		"success":     true,
		"destination": s.relativeToRoot(dstPath),
	})
}

type FileJSONInfo struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Size    int64  `json:"size"`
	Path    string `json:"path"`
	ModTime int64  `json:"mtime"`
	Extra   any    `json:"extra,omitempty"`
}

// path should be absolute
func parseApkInfo(path string) (ai *ApkInfo) {
	defer func() {
		if err := recover(); err != nil {
			log.Println("parse-apk-info panic:", err)
		}
	}()
	apkf, err := apk.OpenFile(path)
	if err != nil {
		return
	}
	defer apkf.Close() // the old androidbinary had no Close, so this used to leak

	ai = &ApkInfo{}
	ai.MainActivity, _ = apkf.MainActivity()
	ai.PackageName = apkf.PackageName()
	// Since androidbinary v1 these are resource references rather than plain
	// values; Int32()/String() resolve them (and report unresolvable ones).
	manifest := apkf.Manifest()
	if code, err := manifest.VersionCode.Int32(); err == nil {
		ai.Version.Code = int(code)
	}
	if name, err := manifest.VersionName.String(); err == nil {
		ai.Version.Name = name
	}
	return
}

func (s *HTTPStaticServer) hInfo(w http.ResponseWriter, r *http.Request) {
	path := mux.Vars(r)["path"]
	relPath, ok := s.safeRealPath(w, r)
	if !ok {
		return
	}

	fi, err := os.Stat(relPath)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	fji := &FileJSONInfo{
		Name:    fi.Name(),
		Size:    fi.Size(),
		Path:    path,
		ModTime: fi.ModTime().UnixNano() / 1e6,
	}
	ext := filepath.Ext(path)
	switch ext {
	case ".md":
		fji.Type = "markdown"
	case ".apk":
		fji.Type = "apk"
		fji.Extra = parseApkInfo(relPath)
	case "":
		fji.Type = "dir"
	default:
		fji.Type = "text"
	}
	data, _ := json.Marshal(fji)
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

func (s *HTTPStaticServer) hZip(w http.ResponseWriter, r *http.Request) {
	realPath, ok := s.safeRealPath(w, r)
	if !ok {
		return
	}
	// An escaping symlink inside the tree would otherwise be archived as a
	// symlink entry whose "content" is the outside target path.
	CompressToZip(w, realPath, func(path string) bool {
		return s.checkWithinRoot(path) != nil
	})
}

func combineURL(r *http.Request, scheme, path string) *url.URL {
	return &url.URL{
		Scheme: scheme,
		Host:   r.Host,
		Path:   path,
	}
}

// requestScheme reports the scheme the *client* used, which is not the same as
// the scheme this process is listening on. TLS is usually terminated by a
// reverse proxy, so r.TLS is nil and r.URL.Scheme is empty even though the user
// is on https - which is exactly why the ipa install link never worked behind a
// proxy.
//
// X-Forwarded-Proto is only trusted when --xheaders was passed; otherwise it is
// attacker controlled input and we fall back to r.TLS.
func (s *HTTPStaticServer) requestScheme(r *http.Request) string {
	if s.XHeaders {
		for _, name := range []string{"X-Forwarded-Proto", "X-Forwarded-Scheme"} {
			proto := r.Header.Get(name)
			// May be a comma separated chain, the first entry is the client one.
			if i := strings.Index(proto, ","); i >= 0 {
				proto = proto[:i]
			}
			switch strings.ToLower(strings.TrimSpace(proto)) {
			case "https":
				return "https"
			case "http":
				return "http"
			}
		}
		// handlers.ProxyHeaders may already have filled this in (it also reads
		// the RFC7239 Forwarded header).
		switch strings.ToLower(r.URL.Scheme) {
		case "https":
			return "https"
		case "http":
			return "http"
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (s *HTTPStaticServer) hPlist(w http.ResponseWriter, r *http.Request) {
	path := mux.Vars(r)["path"]
	// rename *.plist to *.ipa
	if filepath.Ext(path) == ".plist" {
		path = path[0:len(path)-6] + ".ipa"
	}

	relPath, ok := s.safeRealPath(w, r)
	if !ok {
		return
	}
	plinfo, err := parseIPA(relPath)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	baseURL := &url.URL{
		Scheme: s.requestScheme(r),
		Host:   r.Host,
	}
	// The link has to go back through the reverse proxy, so it must carry
	// --prefix.
	data, err := generateDownloadPlist(baseURL, s.urlPath(path), plinfo)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/xml")
	w.Write(data)
}

func (s *HTTPStaticServer) hIpaLink(w http.ResponseWriter, r *http.Request) {
	path := mux.Vars(r)["path"]
	if _, ok := s.safeRealPath(w, r); !ok {
		return
	}
	var plistUrl string

	if s.requestScheme(r) == "https" {
		plistUrl = combineURL(r, "https", s.urlPath("-/ipa/plist/"+path)).String()
	} else if s.PlistProxy != "" {
		// Server-to-self fetch over plain http; the client facing scheme is
		// already known to be http here.
		httpPlistLink := "http://" + r.Host + s.urlPath("-/ipa/plist/"+path)
		url, err := s.genPlistLink(httpPlistLink)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		plistUrl = url
	} else {
		http.Error(w, "500: Server should be https:// or provide valid plistproxy", 500)
		return
	}

	w.Header().Set("Content-Type", "text/html")
	log.Println("PlistURL:", plistUrl)
	renderHTML(w, "assets/ipa-install.html", map[string]string{
		// Prefix is needed so that the page can load its own assets when the
		// server is mounted below a sub path (--prefix /files).
		"Prefix":    s.Prefix,
		"Name":      filepath.Base(path),
		"PlistLink": plistUrl,
	})
}

func (s *HTTPStaticServer) genPlistLink(httpPlistLink string) (plistUrl string, err error) {
	// Maybe need a proxy, a little slowly now.
	pp := s.PlistProxy
	if pp == "" {
		return "", errors.New("plist proxy is not configured")
	}
	resp, err := http.Get(httpPlistLink)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	retData, err := http.Post(pp, "text/xml", bytes.NewBuffer(data))
	if err != nil {
		return
	}
	defer retData.Body.Close()

	jsonData, _ := io.ReadAll(retData.Body)
	var ret map[string]string
	if err = json.Unmarshal(jsonData, &ret); err != nil {
		return
	}
	plistUrl = pp + "/" + ret["key"]
	return
}

type HTTPFileInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"`
}

type AccessTable struct {
	Regex string `yaml:"regex"`
	Allow bool   `yaml:"allow"`
}

// UserControl is a per-token override of the directory level upload/delete
// permissions. Every field is json:"-": this struct is server side
// configuration read from .ghs.yml and must never reach a client.
type UserControl struct {
	Upload bool   `yaml:"upload" json:"-"`
	Delete bool   `yaml:"delete" json:"-"`
	Token  string `yaml:"token" json:"-"`
}

// uploadTokenHeader is the preferred way to pass an upload/delete token.
const uploadTokenHeader = "X-Upload-Token"

// requestToken extracts the upload/delete token from the request.
//
// The token is read from the X-Upload-Token header first, then from the request
// *body* form (r.PostFormValue only looks at the body, never at the query
// string). Query string tokens are deliberately not accepted anymore: the
// access log prints the request URI, so a ?token=... would leak into log files,
// browser history and Referer headers.
func requestToken(r *http.Request) string {
	if token := r.Header.Get(uploadTokenHeader); token != "" {
		return token
	}
	return r.PostFormValue("token")
}

type AccessConf struct {
	Upload       bool          `yaml:"upload" json:"upload"`
	Delete       bool          `yaml:"delete" json:"delete"`
	Users        []UserControl `yaml:"users" json:"-"`
	AccessTables []AccessTable `yaml:"accessTables" json:"-"`
	// ReadOnly comes from --readonly only. yaml:"-" makes sure a .ghs.yml can
	// never turn it off again.
	ReadOnly bool `yaml:"-" json:"-"`
}

// AuthInfo is the only authorization information ever sent to the browser:
// whether *this* request is allowed to upload / delete. The rules themselves
// (tokens included) stay on the server.
type AuthInfo struct {
	Upload bool `json:"upload"`
	Delete bool `json:"delete"`
}

// reCache memoizes compiled .ghs.yml accessTables regexes. It is read and
// written from every request goroutine, so it needs a lock: an unsynchronized
// map write is a "concurrent map writes" fatal error that kills the process.
var (
	reCacheMu sync.RWMutex
	reCache   = make(map[string]*regexp.Regexp)
)

// cachedRegexp compiles expr at most once. A nil result means "wrong format",
// which is cached too so that a broken config is not recompiled every request.
func cachedRegexp(expr string) *regexp.Regexp {
	reCacheMu.RLock()
	pattern, ok := reCache[expr]
	reCacheMu.RUnlock()
	if ok {
		return pattern
	}

	pattern, err := regexp.Compile(expr)
	if err != nil {
		pattern = nil
	}
	reCacheMu.Lock()
	reCache[expr] = pattern
	reCacheMu.Unlock()
	return pattern
}

func (c *AccessConf) canAccess(fileName string) bool {
	for _, table := range c.AccessTables {
		pattern := cachedRegexp(table.Regex)
		// skip wrong format regex
		if pattern == nil {
			continue
		}
		if pattern.MatchString(fileName) {
			return table.Allow
		}
	}
	return true
}

// findUserByToken returns the .ghs.yml user rule matching token, if any.
func (c *AccessConf) findUserByToken(token string) *UserControl {
	if token == "" {
		return nil
	}
	for i := range c.Users {
		rule := &c.Users[i]
		if rule.Token == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(rule.Token), []byte(token)) == 1 {
			return rule
		}
	}
	return nil
}

func (c *AccessConf) canDelete(r *http.Request) bool {
	if c.ReadOnly {
		return false
	}
	if rule := c.findUserByToken(requestToken(r)); rule != nil {
		return rule.Delete
	}
	return c.Delete
}

func (c *AccessConf) canUploadByToken(token string) bool {
	if c.ReadOnly {
		return false
	}
	if rule := c.findUserByToken(token); rule != nil {
		return rule.Upload
	}
	return c.Upload
}

func (c *AccessConf) canUpload(r *http.Request) bool {
	return c.canUploadByToken(requestToken(r))
}

func (s *HTTPStaticServer) hJSONList(w http.ResponseWriter, r *http.Request) {
	requestPath := mux.Vars(r)["path"]
	realPath, ok := s.safeRealPath(w, r)
	if !ok {
		return
	}
	search := r.FormValue("search")
	auth := s.readAccessConf(realPath)
	authInfo := AuthInfo{
		Upload: auth.canUpload(r),
		Delete: auth.canDelete(r),
	}
	maxDepth := s.DeepPathMaxDepth

	// path string -> info os.FileInfo
	fileInfoMap := make(map[string]os.FileInfo, 0)

	if search != "" {
		results := s.findIndex(search)
		if len(results) > 50 { // max 50
			results = results[:50]
		}
		for _, item := range results {
			if !pathHasPrefix(item.Path, requestPath) {
				continue
			}
			if item.Info.Mode()&os.ModeSymlink != 0 {
				if err := s.checkWithinRoot(filepath.Join(s.Root, item.Path)); err != nil {
					continue
				}
			}
			fileInfoMap[item.Path] = item.Info
		}
	} else {
		entries, err := os.ReadDir(realPath)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		for _, entry := range entries {
			// Hide symlinks that leave the served root; otherwise the listing
			// would advertise files the handlers will refuse to serve anyway.
			if entry.Type()&os.ModeSymlink != 0 {
				if err := s.checkWithinRoot(filepath.Join(realPath, entry.Name())); err != nil {
					continue
				}
			}
			info, err := entry.Info()
			if err != nil {
				continue // raced with a concurrent delete
			}
			fileInfoMap[filepath.Join(requestPath, entry.Name())] = info
		}
	}

	// turn file list -> json
	lrs := make([]HTTPFileInfo, 0)
	for path, info := range fileInfoMap {
		if info.Name() == YAMLCONF { // never advertise the access config
			continue
		}
		if !auth.canAccess(info.Name()) {
			continue
		}
		lr := HTTPFileInfo{
			Name:    info.Name(),
			Path:    path,
			ModTime: info.ModTime().UnixNano() / 1e6,
		}
		if search != "" {
			name, err := filepath.Rel(requestPath, path)
			if err != nil {
				log.Println(requestPath, path, err)
			}
			lr.Name = filepath.ToSlash(name) // fix for windows
		}
		if info.IsDir() {
			name := deepPath(realPath, info.Name(), maxDepth)
			lr.Name = name
			lr.Path = filepath.Join(filepath.Dir(path), name)
			lr.Type = "dir"
			lr.Size = s.historyDirSize(lr.Path)
		} else {
			lr.Type = "file"
			lr.Size = info.Size() // formatSize(info)
		}
		lrs = append(lrs, lr)
	}

	data, _ := json.Marshal(map[string]any{
		"files": lrs,
		"auth":  authInfo,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

var dirInfoSize = Directory{size: make(map[string]dirSizeEntry), mutex: &sync.RWMutex{}}

func (s *HTTPStaticServer) makeIndex() error {
	var indexes = make([]IndexFileItem, 0)
	var err = filepath.Walk(s.Root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			log.Printf("WARN: Visit path: %s error: %v", strconv.Quote(path), err)
			return filepath.SkipDir
			// return err
		}
		if info.IsDir() {
			return nil
		}

		path, _ = filepath.Rel(s.Root, path)
		path = filepath.ToSlash(path)
		indexes = append(indexes, IndexFileItem{path, info})
		return nil
	})
	s.indexes.Store(indexes)
	// Sizes computed from the previous index are stale now.
	dirInfoSize.clear()
	return err
}

func (s *HTTPStaticServer) historyDirSize(dir string) int64 {
	if size, ok := dirInfoSize.get(dir); ok {
		return size
	}

	var size int64
	for _, fitem := range s.getIndexes() {
		if pathHasPrefix(fitem.Path, dir) {
			size += fitem.Info.Size()
		}
	}

	dirInfoSize.set(dir, size)
	return size
}

func (s *HTTPStaticServer) findIndex(text string) []IndexFileItem {
	ret := make([]IndexFileItem, 0)
	for _, item := range s.getIndexes() {
		ok := true
		// search algorithm, space for AND
		for _, keyword := range strings.Fields(text) {
			needContains := true
			if strings.HasPrefix(keyword, "-") {
				needContains = false
				keyword = keyword[1:]
			}
			if keyword == "" {
				continue
			}
			ok = (needContains == strings.Contains(strings.ToLower(item.Path), strings.ToLower(keyword)))
			if !ok {
				break
			}
		}
		if ok {
			ret = append(ret, item)
		}
	}
	return ret
}

func (s *HTTPStaticServer) defaultAccessConf() AccessConf {
	return AccessConf{
		Upload:   s.Upload && !s.ReadOnly,
		Delete:   s.Delete && !s.ReadOnly,
		ReadOnly: s.ReadOnly,
	}
}

func (s *HTTPStaticServer) readAccessConf(realPath string) (ac AccessConf) {
	relativePath, err := filepath.Rel(s.Root, realPath)
	if err != nil || relativePath == "." || relativePath == "" { // actually relativePath is always "." if root == realPath
		ac = s.defaultAccessConf()
		realPath = s.Root
	} else {
		parentPath := filepath.Dir(realPath)
		ac = s.readAccessConf(parentPath)
	}
	if isFile(realPath) {
		realPath = filepath.Dir(realPath)
	}
	cfgFile := filepath.Join(realPath, YAMLCONF)
	data, err := os.ReadFile(cfgFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		log.Printf("Err read .ghs.yml: %v", err)
	}
	err = yaml.Unmarshal(data, &ac)
	if err != nil {
		log.Printf("Err format .ghs.yml: %v", err)
	}
	return
}

func deepPath(basedir, name string, maxDepth int) string {
	// loop max 5, incase of for loop not finished
	for depth := 0; depth <= maxDepth; depth += 1 {
		entries, err := os.ReadDir(filepath.Join(basedir, name))
		if err != nil || len(entries) != 1 {
			break
		}
		if entries[0].IsDir() {
			name = filepath.ToSlash(filepath.Join(name, entries[0].Name()))
		} else {
			break
		}
	}
	return name
}

func assetsContent(name string) string {
	fd, err := Assets.Open(name)
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(fd)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// TODO: I need to read more abouthtml/template
var (
	funcMap template.FuncMap
)

func init() {
	funcMap = template.FuncMap{
		"title": titleCase,
		"urlhash": func(path string) string {
			httpFile, err := Assets.Open(path)
			if err != nil {
				return path + "#no-such-file"
			}
			info, err := httpFile.Stat()
			if err != nil {
				return path + "#stat-error"
			}
			return fmt.Sprintf("%s?t=%d", path, info.ModTime().Unix())
		},
	}
}

// _tmpls is filled lazily from request goroutines, so it needs a lock too.
var (
	_tmplsMu sync.RWMutex
	_tmpls   = make(map[string]*template.Template)
)

func renderHTML(w http.ResponseWriter, name string, v any) {
	_tmplsMu.RLock()
	t, ok := _tmpls[name]
	_tmplsMu.RUnlock()
	if !ok {
		t = template.Must(template.New(name).Funcs(funcMap).Delims("[[", "]]").Parse(assetsContent(name)))
		_tmplsMu.Lock()
		_tmpls[name] = t
		_tmplsMu.Unlock()
	}
	if err := t.Execute(w, v); err != nil {
		log.Printf("WARN: render %s: %v", name, err)
	}
}

// writeJSON encodes v onto an already prepared response. An encoding failure
// can only be reported to the log; the status line is long gone by then.
func writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("WARN: write json response: %v", err)
	}
}

func checkFilename(name string) error {
	if name == "" {
		return errors.New("name should not be empty")
	}
	if name == "." || name == ".." {
		return errors.New("name should not be \".\" or \"..\"")
	}
	if strings.ContainsAny(name, "\\/:*<>|") {
		return errors.New("name should not contain \\/:*<>|")
	}
	return nil
}

func (s *HTTPStaticServer) hVideoPlayer(w http.ResponseWriter, r *http.Request) {
	path := mux.Vars(r)["path"]
	realPath, ok := s.safeRealPath(w, r)
	if !ok {
		return
	}
	extension := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))

	if _, err := os.Stat(realPath); errors.Is(err, os.ErrNotExist) {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	fileName := filepath.Base(path)

	// Build the URL through net/url so that spaces, '#', '?' and non-ascii
	// characters in the file name are escaped properly instead of being pasted
	// in raw with fmt.Sprintf.
	videoURL := combineURL(r, s.requestScheme(r), s.urlPath(path)).String()

	renderHTML(w, "assets/video-player.html", map[string]any{
		// Without Prefix the page's own css/js 404 under --prefix.
		"Prefix":    s.Prefix,
		"FileName":  fileName,
		"VideoURL":  videoURL,
		"Extension": extension,
	})
}
