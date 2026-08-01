package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/gorilla/mux"
	"gopkg.in/yaml.v3"
)

type Configure struct {
	Conf            string `yaml:"-"`
	Addr            string `yaml:"addr"`
	Port            int    `yaml:"port"`
	Root            string `yaml:"root"`
	Prefix          string `yaml:"prefix"`
	Cert            string `yaml:"cert"`
	Key             string `yaml:"key"`
	Theme           string `yaml:"theme"`
	XHeaders        bool   `yaml:"xheaders"`
	Upload          bool   `yaml:"upload"`
	Delete          bool   `yaml:"delete"`
	PlistProxy      string `yaml:"plistproxy"`
	Title           string `yaml:"title"`
	Debug           bool   `yaml:"debug"`
	GoogleTrackerID string `yaml:"google-tracker-id"`
	Auth            struct {
		Type string   `yaml:"type"` // http
		HTTP []string `yaml:"http"`
	} `yaml:"auth"`
	DeepPathMaxDepth int    `yaml:"deep-path-max-depth"`
	NoIndex          bool   `yaml:"no-index"`
	MaxUploadSize    string `yaml:"max-upload-size"`
	CORS             string `yaml:"cors"`
	FollowSymlinks   bool   `yaml:"follow-symlinks"`
	ReadOnly         bool   `yaml:"readonly"`
}

const (
	// readHeaderTimeout only bounds how long a client may take to send its
	// request headers, which is what Slowloris abuses. Deliberately NO
	// ReadTimeout / WriteTimeout: this is a file server, and those two would
	// cut large uploads/downloads in half mid-transfer.
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 1 << 20
)

// sensitiveQueryParams are redacted before a request URI reaches the log file.
var sensitiveQueryParams = map[string]bool{
	"token": true,
}

// sanitizeURI strips secrets out of a request URI before logging it.
func sanitizeURI(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return "<unparsable-uri>"
	}
	if u.RawQuery == "" {
		return u.Path
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		// Cannot tell what is in there, drop the whole query string.
		return u.Path + "?<unparsable-query>"
	}
	redacted := false
	for k := range q {
		if sensitiveQueryParams[strings.ToLower(k)] {
			q.Set(k, "REDACTED")
			redacted = true
		}
	}
	if !redacted {
		return uri
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// statusResponseWriter remembers the status code so the access log can print
// it. net/http gives no other way to observe it after the fact.
//
// Unwrap lets http.ResponseController reach the real writer, and ReadFrom is
// forwarded so that downloads keep using sendfile instead of falling back to a
// userspace copy loop.
type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(w.ResponseWriter, r)
}

func (w *statusResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// clientIPFromHeaders extracts the originating client IP from the proxy
// headers, or "" when there is nothing trustworthy to use.
//
// X-Forwarded-For is a chain "client, proxy1, proxy2"; the left-most entry is
// the original client. Some proxies append a port, so both "1.2.3.4" and
// "1.2.3.4:5678" / "[::1]:5678" are accepted. Anything net.ParseIP cannot make
// sense of is ignored, so that a hand-crafted header cannot inject arbitrary
// text into the access log.
func clientIPFromHeaders(r *http.Request) string {
	for _, header := range []string{"X-Forwarded-For", "X-Real-IP"} {
		v := r.Header.Get(header)
		if v == "" {
			continue
		}
		candidate := strings.TrimSpace(strings.Split(v, ",")[0])
		if ip := net.ParseIP(candidate); ip != nil {
			return ip.String()
		}
		// Retry as host:port, which is what some proxies emit.
		if host, _, err := net.SplitHostPort(candidate); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return ip.String()
			}
		}
	}
	return ""
}

// proxyHeaders rewrites RemoteAddr to the real client IP taken from
// X-Forwarded-For / X-Real-IP, so that the access log records the client rather
// than the reverse proxy. Installed only when --xheaders is on.
//
// It replaces gorilla/handlers.ProxyHeaders: that whole module (plus its
// felixge/httpsnoop dependency) was pulled in for this one function, and the
// scheme half of its job is already done by HTTPStaticServer.requestScheme.
//
// The result keeps the host:port shape (net.JoinHostPort also brackets IPv6),
// because remoteIP and anything else downstream calls net.SplitHostPort on it.
func proxyHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip := clientIPFromHeaders(r); ip != "" {
			port := "0" // the client's source port is unknowable behind a proxy
			if _, p, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				port = p
			}
			r.RemoteAddr = net.JoinHostPort(ip, port)
		}
		next.ServeHTTP(w, r)
	})
}

// remoteIP is the client address as this process sees it. With --xheaders,
// proxyHeaders has already rewritten RemoteAddr to the address taken from
// X-Forwarded-For / X-Real-IP.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// accessLog prints one line per request. It replaces
// github.com/codeskyblue/go-accesslog (last touched in 2017) - that whole
// dependency existed only for these ~20 lines.
func accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusResponseWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		status := sw.status
		if status == 0 { // handler wrote nothing at all
			status = http.StatusOK
		}
		uri := r.RequestURI
		if uri == "" {
			uri = r.URL.RequestURI()
		}
		// sanitizeURI keeps ?token=... out of the log file.
		log.Printf("%s - %s %d %s", remoteIP(r), r.Method, status, sanitizeURI(uri))
	})
}

var (
	gcfg = Configure{}

	VERSION   = "unknown"
	BUILDTIME = "unknown time"
	GITCOMMIT = "unknown git commit"
	SITE      = "https://github.com/codeskyblue/gohttpserver"
)

func versionMessage() string {
	t := template.Must(template.New("version").Parse(`GoHTTPServer
  Version:        {{.Version}}
  Go version:     {{.GoVersion}}
  OS/Arch:        {{.OSArch}}
  Git commit:     {{.GitCommit}}
  Built:          {{.Built}}
  Site:           {{.Site}}`))
	buf := bytes.NewBuffer(nil)
	// The template is a constant, it cannot fail to execute.
	_ = t.Execute(buf, map[string]any{
		"Version":   VERSION,
		"GoVersion": runtime.Version(),
		"OSArch":    runtime.GOOS + "/" + runtime.GOARCH,
		"GitCommit": GITCOMMIT,
		"Built":     BUILDTIME,
		"Site":      SITE,
	})
	return buf.String()
}

// stringsFlag is a repeatable string option, ie --auth-http a:1 --auth-http b:2.
// The standard flag package has no equivalent built in.
type stringsFlag []string

func (s *stringsFlag) String() string { return strings.Join(*s, ",") }

func (s *stringsFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// errVersionRequested is returned by parseArgs for --version, so that the
// parsing code stays free of os.Exit and remains testable.
var errVersionRequested = errors.New("version requested")

// defaultConfigure holds the built-in defaults, ie what you get with no flags
// and no config file.
func defaultConfigure() Configure {
	cfg := Configure{}
	cfg.Root = "./"
	cfg.Port = 8000
	cfg.Addr = ""
	cfg.Theme = "black"
	// Both of these default to empty on purpose. Upstream used to default to the
	// original author's Google Analytics account and to a long dead heroku
	// plistproxy instance, i.e. a private file server would report its traffic
	// and leak its URLs/file paths to third parties out of the box.
	cfg.PlistProxy = ""
	cfg.GoogleTrackerID = ""
	cfg.Title = "Go HTTP File Server"
	cfg.DeepPathMaxDepth = 5
	cfg.NoIndex = false
	cfg.MaxUploadSize = "1GB"
	return cfg
}

// newFlagSet binds every command line option to cfg. authHTTP is kept out of
// cfg because it is repeatable and therefore has to be reset between the two
// parsing passes (see parseArgs).
func newFlagSet(cfg *Configure, authHTTP *stringsFlag, showVersion *bool) *flag.FlagSet {
	fs := flag.NewFlagSet("gohttpserver", flag.ContinueOnError)

	fs.StringVar(&cfg.Conf, "conf", cfg.Conf, "config file path, yaml format")
	fs.StringVar(&cfg.Root, "root", cfg.Root, "root directory")
	fs.StringVar(&cfg.Root, "r", cfg.Root, "shorthand for --root")
	fs.StringVar(&cfg.Prefix, "prefix", cfg.Prefix, "url prefix, eg /foo")
	fs.IntVar(&cfg.Port, "port", cfg.Port, "listen port")
	fs.StringVar(&cfg.Addr, "addr", cfg.Addr, "listen address, eg 127.0.0.1:8000 (overrides --port)")
	fs.StringVar(&cfg.Addr, "a", cfg.Addr, "shorthand for --addr")
	fs.StringVar(&cfg.Cert, "cert", cfg.Cert, "tls cert.pem path")
	fs.StringVar(&cfg.Key, "key", cfg.Key, "tls key.pem path")
	fs.StringVar(&cfg.Auth.Type, "auth-type", cfg.Auth.Type, "auth type, only <http> (basic auth) is supported")
	fs.Var(authHTTP, "auth-http", "HTTP basic auth (ex: user:pass), repeatable")
	fs.StringVar(&cfg.Theme, "theme", cfg.Theme, "web theme, one of <black|green>")
	fs.BoolVar(&cfg.Upload, "upload", cfg.Upload, "enable upload support")
	fs.BoolVar(&cfg.Delete, "delete", cfg.Delete, "enable delete support")
	fs.BoolVar(&cfg.XHeaders, "xheaders", cfg.XHeaders, "trust X-Forwarded-* headers, use only behind a reverse proxy")
	fs.BoolVar(&cfg.Debug, "debug", cfg.Debug, "enable debug mode")
	fs.StringVar(&cfg.PlistProxy, "plistproxy", cfg.PlistProxy, "plist proxy when server is not https, empty (default) disables it")
	fs.StringVar(&cfg.PlistProxy, "p", cfg.PlistProxy, "shorthand for --plistproxy")
	fs.StringVar(&cfg.Title, "title", cfg.Title, "server title")
	fs.StringVar(&cfg.GoogleTrackerID, "google-tracker-id", cfg.GoogleTrackerID, "Google Analytics tracker id, empty (default) disables it")
	fs.IntVar(&cfg.DeepPathMaxDepth, "deep-path-max-depth", cfg.DeepPathMaxDepth, "set to -1 to not combine dirs")
	fs.BoolVar(&cfg.NoIndex, "no-index", cfg.NoIndex, "disable indexing")
	fs.StringVar(&cfg.MaxUploadSize, "max-upload-size", cfg.MaxUploadSize, "max size of a single upload request, eg 1GB, 500MB; 0 means unlimited")
	fs.StringVar(&cfg.CORS, "cors", cfg.CORS, "comma separated list of allowed CORS origins, eg https://a.com,https://b.com; empty (default) disables CORS entirely")
	fs.BoolVar(&cfg.FollowSymlinks, "follow-symlinks", cfg.FollowSymlinks, "follow symlinks that point outside the root directory (unsafe, default false)")
	fs.BoolVar(&cfg.ReadOnly, "readonly", cfg.ReadOnly, "force upload and delete off, overriding every other setting including .ghs.yml")
	fs.BoolVar(showVersion, "version", false, "print version information and exit")

	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "gohttpserver - a simple HTTP file server\n\nUsage: gohttpserver [options]\n\nOptions (both -flag and --flag are accepted):\n")
		fs.PrintDefaults()
	}
	return fs
}

// parseArgs turns a command line into a Configure.
//
// Precedence is: command line > --conf yaml file > built-in defaults. It is
// implemented with two passes over the same FlagSet: the first one only tells
// us whether a config file was given, the file is then merged on top, and the
// second pass re-applies the flags that were actually present on the command
// line (flag.Parse only writes the options it sees, so untouched fields keep
// the value coming from the file).
func parseArgs(args []string) (*Configure, error) {
	cfg := defaultConfigure()
	var authHTTP stringsFlag
	var showVersion bool

	fs := newFlagSet(&cfg, &authHTTP, &showVersion)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if showVersion {
		return nil, errVersionRequested
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return nil, fmt.Errorf("unexpected argument %s (this program takes options only)", strconv.Quote(fs.Arg(0)))
	}

	if cfg.Conf != "" {
		ymlData, err := os.ReadFile(cfg.Conf)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(ymlData, &cfg); err != nil {
			return nil, fmt.Errorf("parse %s: %w", strconv.Quote(cfg.Conf), err)
		}
		authHTTP = nil // the command line values are re-collected below
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
	}
	if len(authHTTP) > 0 {
		cfg.Auth.HTTP = authHTTP
	}
	return &cfg, nil
}

func fixPrefix(prefix string) string {
	prefix = regexp.MustCompile(`/*$`).ReplaceAllString(prefix, "")
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	if prefix == "/" {
		prefix = ""
	}
	return prefix
}

// parseCORSOrigins turns "https://a.example, https://b.example" into a set.
func parseCORSOrigins(s string) []string {
	origins := make([]string, 0)
	for _, o := range strings.Split(s, ",") {
		o = strings.TrimSpace(o)
		if o != "" {
			origins = append(origins, o)
		}
	}
	return origins
}

// corsMiddleware only ever answers origins that were explicitly allowed on the
// command line. It must be installed *inside* the authentication middleware so
// that preflight OPTIONS requests are authenticated like everything else.
func corsMiddleware(origins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]bool, len(origins))
	for _, o := range origins {
		allowed[o] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" && allowed[origin] {
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Upload-Token")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// authHTTPHint is appended to every --auth-http error, because the failure mode
// people actually hit is "everything answers 401 and I have no idea why".
const authHTTPHint = `--auth-type http needs at least one --auth-http user:pass ` +
	`(repeat the flag for more users), or an equivalent auth.http list in the --conf file`

// parseBasicAuthUsers validates the --auth-http entries and turns them into a
// user -> password map.
//
// This used to silently drop anything without a colon, which combined with an
// empty list produced a server where every single request failed to
// authenticate. That is fail-closed, but it is also unexplainable from the
// outside, so every problem is now a hard startup error instead.
func parseBasicAuthUsers(auths []string) (map[string]string, error) {
	userPassMap := make(map[string]string, len(auths))
	for _, auth := range auths {
		user, pass, ok := strings.Cut(auth, ":")
		if !ok {
			return nil, fmt.Errorf("--auth-http %s: missing ':' separator, expected user:pass; %s",
				strconv.Quote(auth), authHTTPHint)
		}
		if user == "" {
			return nil, fmt.Errorf("--auth-http %s: empty user name, expected user:pass; %s",
				strconv.Quote(auth), authHTTPHint)
		}
		if _, dup := userPassMap[user]; dup {
			return nil, fmt.Errorf("--auth-http: user %s is configured more than once, "+
				"remove the duplicate so it is unambiguous which password applies", strconv.Quote(user))
		}
		if pass == "" {
			log.Printf("WARN: --auth-http user %s has an empty password", strconv.Quote(user))
		}
		userPassMap[user] = pass
	}
	if len(userPassMap) == 0 {
		return nil, fmt.Errorf("no HTTP basic auth user configured: %s", authHTTPHint)
	}
	return userPassMap, nil
}

// basicAuthRealm is sent in the WWW-Authenticate challenge. Kept at the value
// github.com/goji/httpauth was configured with, so saved browser credentials
// keep working across the upgrade.
const basicAuthRealm = "Restricted"

// multiBasicAuth is HTTP Basic Auth against a user -> password map.
//
// It replaces github.com/goji/httpauth (unmaintained since 2016). That
// dependency only ever provided the header plumbing anyway - the actual
// comparison was already this function's AuthFunc.
//
// Passwords are compared as SHA-256 digests so that the memcmp always runs over
// the same number of bytes regardless of password length, and an unknown user
// is compared against a fixed decoy digest so that "no such user" and "wrong
// password" cost the same.
func multiBasicAuth(userPassMap map[string]string) func(http.Handler) http.Handler {
	digests := make(map[string][sha256.Size]byte, len(userPassMap))
	for user, pass := range userPassMap {
		digests[user] = sha256.Sum256([]byte(pass))
	}
	decoy := sha256.Sum256([]byte("gohttpserver: no such user"))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, hasAuth := r.BasicAuth()
			want, known := digests[user]
			if !known {
				want = decoy
			}
			got := sha256.Sum256([]byte(pass))
			// Both operands are evaluated before the branch on purpose: the
			// comparison must happen even for an unknown user.
			match := subtle.ConstantTimeCompare(got[:], want[:])
			if hasAuth && known && match == 1 {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q", basicAuthRealm))
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		})
	}
}

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		switch {
		case errors.Is(err, errVersionRequested):
			fmt.Println(versionMessage())
			os.Exit(0)
		case errors.Is(err, flag.ErrHelp):
			os.Exit(0) // usage has already been printed by the flag package
		}
		log.Fatal(err)
	}
	gcfg = *cfg

	if gcfg.Debug {
		data, _ := yaml.Marshal(gcfg)
		fmt.Printf("--- config ---\n%s\n", string(data))
	}
	log.SetFlags(log.Lshortfile | log.LstdFlags)

	// Validate the auth configuration up front: a typo here has to fail before
	// the server starts announcing itself, not turn into a wall of 401s.
	var basicAuthUsers map[string]string
	switch gcfg.Auth.Type {
	case "":
		// no authentication
	case "http":
		basicAuthUsers, err = parseBasicAuthUsers(gcfg.Auth.HTTP)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("http basic auth enabled for %d user(s)", len(basicAuthUsers))
	default:
		log.Fatalf("unsupported --auth-type %s, only \"http\" (basic auth) is supported", strconv.Quote(gcfg.Auth.Type))
	}

	// make sure prefix matches: ^/.*[^/]$
	gcfg.Prefix = fixPrefix(gcfg.Prefix)
	if gcfg.Prefix != "" {
		log.Printf("url prefix: %s", gcfg.Prefix)
	}

	ss := NewHTTPStaticServer(gcfg.Root, gcfg.NoIndex)
	ss.Prefix = gcfg.Prefix
	ss.Theme = gcfg.Theme
	ss.Title = gcfg.Title
	ss.GoogleTrackerID = gcfg.GoogleTrackerID
	// --readonly wins over every other setting, including .ghs.yml.
	ss.ReadOnly = gcfg.ReadOnly
	ss.Upload = gcfg.Upload && !gcfg.ReadOnly
	ss.Delete = gcfg.Delete && !gcfg.ReadOnly
	if gcfg.ReadOnly {
		log.Printf("readonly mode: upload and delete are disabled")
	}
	ss.DeepPathMaxDepth = gcfg.DeepPathMaxDepth
	ss.FollowSymlinks = gcfg.FollowSymlinks
	ss.XHeaders = gcfg.XHeaders
	if ss.FollowSymlinks {
		log.Printf("WARN: --follow-symlinks is on, symlinks may expose files outside %s", strconv.Quote(ss.Root))
	}

	maxUploadSize, err := parseHumanSize(gcfg.MaxUploadSize)
	if err != nil {
		log.Fatalf("--max-upload-size: %v", err)
	}
	ss.MaxUploadSize = maxUploadSize
	if maxUploadSize > 0 {
		log.Printf("max upload size: %d bytes", maxUploadSize)
	} else {
		log.Printf("max upload size: unlimited")
	}

	if gcfg.PlistProxy != "" {
		u, err := url.Parse(gcfg.PlistProxy)
		if err != nil {
			log.Fatal(err)
		}
		u.Scheme = "https"
		ss.PlistProxy = u.String()
	}
	if ss.PlistProxy != "" {
		log.Printf("plistproxy: %s", strconv.Quote(ss.PlistProxy))
	}

	var hdlr http.Handler = ss

	hdlr = accessLog(hdlr)

	// CORS is off unless origins were explicitly configured, and it is wrapped
	// *inside* the auth middleware below so that OPTIONS is authenticated too.
	if origins := parseCORSOrigins(gcfg.CORS); len(origins) > 0 {
		log.Printf("CORS enabled for origins: %v", origins)
		hdlr = corsMiddleware(origins)(hdlr)
	}

	// HTTP Basic Authentication (already validated above)
	if basicAuthUsers != nil {
		hdlr = multiBasicAuth(basicAuthUsers)(hdlr)
	}

	if gcfg.XHeaders {
		hdlr = proxyHeaders(hdlr)
	}

	mainRouter := mux.NewRouter()
	router := mainRouter
	if gcfg.Prefix != "" {
		router = mainRouter.PathPrefix(gcfg.Prefix).Subrouter()
		mainRouter.Handle(gcfg.Prefix, hdlr)
		mainRouter.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, gcfg.Prefix, http.StatusTemporaryRedirect)
		})
	}

	router.PathPrefix("/-/assets/").Handler(http.StripPrefix(gcfg.Prefix+"/-/", http.FileServer(Assets)))
	router.HandleFunc("/-/sysinfo", func(w http.ResponseWriter, r *http.Request) {
		data, _ := json.Marshal(map[string]any{
			"version": VERSION,
		})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
		w.Write(data)
	})
	router.PathPrefix("/").Handler(hdlr)

	if gcfg.Addr == "" {
		gcfg.Addr = fmt.Sprintf(":%d", gcfg.Port)
	}
	if !strings.Contains(gcfg.Addr, ":") {
		gcfg.Addr = ":" + gcfg.Addr
	}
	_, port, _ := net.SplitHostPort(gcfg.Addr)
	log.Printf("listening on %s, local address http://%s:%s\n", strconv.Quote(gcfg.Addr), getLocalIP(), port)

	srv := &http.Server{
		Handler: mainRouter,
		Addr:    gcfg.Addr,
		// See the comment on readHeaderTimeout: no ReadTimeout/WriteTimeout on
		// purpose, they would break large file transfers.
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	if gcfg.Key != "" && gcfg.Cert != "" {
		err = srv.ListenAndServeTLS(gcfg.Cert, gcfg.Key)
	} else {
		err = srv.ListenAndServe()
	}
	log.Fatal(err)
}
