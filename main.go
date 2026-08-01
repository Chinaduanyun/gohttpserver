package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io/ioutil"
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

	"github.com/alecthomas/kingpin"
	accesslog "github.com/codeskyblue/go-accesslog"
	"github.com/go-yaml/yaml"
	"github.com/goji/httpauth"
	"github.com/gorilla/handlers"
	"github.com/gorilla/mux"
)

type Configure struct {
	Conf            *os.File `yaml:"-"`
	Addr            string   `yaml:"addr"`
	Port            int      `yaml:"port"`
	Root            string   `yaml:"root"`
	Prefix          string   `yaml:"prefix"`
	HTTPAuth        string   `yaml:"httpauth"`
	Cert            string   `yaml:"cert"`
	Key             string   `yaml:"key"`
	Theme           string   `yaml:"theme"`
	XHeaders        bool     `yaml:"xheaders"`
	Upload          bool     `yaml:"upload"`
	Delete          bool     `yaml:"delete"`
	PlistProxy      string   `yaml:"plistproxy"`
	Title           string   `yaml:"title"`
	Debug           bool     `yaml:"debug"`
	GoogleTrackerID string   `yaml:"google-tracker-id"`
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

type httpLogger struct{}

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

func (l httpLogger) Log(record accesslog.LogRecord) {
	// record.Ip comes from r.RemoteAddr; when --xheaders is on,
	// handlers.ProxyHeaders has already rewritten it to the real client IP
	// taken from X-Forwarded-For / X-Real-IP.
	log.Printf("%s - %s %d %s", record.Ip, record.Method, record.Status, sanitizeURI(record.Uri))
}

var (
	gcfg   = Configure{}
	logger = httpLogger{}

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
	t.Execute(buf, map[string]interface{}{
		"Version":   VERSION,
		"GoVersion": runtime.Version(),
		"OSArch":    runtime.GOOS + "/" + runtime.GOARCH,
		"GitCommit": GITCOMMIT,
		"Built":     BUILDTIME,
		"Site":      SITE,
	})
	return buf.String()
}

func parseFlags() error {
	// initial default conf
	gcfg.Root = "./"
	gcfg.Port = 8000
	gcfg.Addr = ""
	gcfg.Theme = "black"
	// Both of these default to empty on purpose. Upstream used to default to the
	// original author's Google Analytics account and to a long dead heroku
	// plistproxy instance, i.e. a private file server would report its traffic
	// and leak its URLs/file paths to third parties out of the box.
	gcfg.PlistProxy = ""
	gcfg.GoogleTrackerID = ""
	gcfg.Title = "Go HTTP File Server"
	gcfg.DeepPathMaxDepth = 5
	gcfg.NoIndex = false
	gcfg.MaxUploadSize = "1GB"

	kingpin.HelpFlag.Short('h')
	kingpin.Version(versionMessage())
	kingpin.Flag("conf", "config file path, yaml format").FileVar(&gcfg.Conf)
	kingpin.Flag("root", "root directory, default ./").Short('r').StringVar(&gcfg.Root)
	kingpin.Flag("prefix", "url prefix, eg /foo").StringVar(&gcfg.Prefix)
	kingpin.Flag("port", "listen port, default 8000").IntVar(&gcfg.Port)
	kingpin.Flag("addr", "listen address, eg 127.0.0.1:8000").Short('a').StringVar(&gcfg.Addr)
	kingpin.Flag("cert", "tls cert.pem path").StringVar(&gcfg.Cert)
	kingpin.Flag("key", "tls key.pem path").StringVar(&gcfg.Key)
	kingpin.Flag("auth-type", "Auth type <http>").StringVar(&gcfg.Auth.Type)
	kingpin.Flag("auth-http", "HTTP basic auth (ex: user:pass)").StringsVar(&gcfg.Auth.HTTP)
	kingpin.Flag("theme", "web theme, one of <black|green>").StringVar(&gcfg.Theme)
	kingpin.Flag("upload", "enable upload support").BoolVar(&gcfg.Upload)
	kingpin.Flag("delete", "enable delete support").BoolVar(&gcfg.Delete)
	kingpin.Flag("xheaders", "used when behide nginx").BoolVar(&gcfg.XHeaders)
	kingpin.Flag("debug", "enable debug mode").BoolVar(&gcfg.Debug)
	kingpin.Flag("plistproxy", "plist proxy when server is not https, empty (default) disables it").Short('p').StringVar(&gcfg.PlistProxy)
	kingpin.Flag("title", "server title").StringVar(&gcfg.Title)
	kingpin.Flag("google-tracker-id", "Google Analytics tracker id, empty (default) disables it").StringVar(&gcfg.GoogleTrackerID)
	kingpin.Flag("deep-path-max-depth", "set to -1 to not combine dirs").IntVar(&gcfg.DeepPathMaxDepth)
	kingpin.Flag("no-index", "disable indexing").BoolVar(&gcfg.NoIndex)
	kingpin.Flag("max-upload-size", "max size of a single upload request, eg 1GB, 500MB; 0 means unlimited").StringVar(&gcfg.MaxUploadSize)
	kingpin.Flag("cors", "comma separated list of allowed CORS origins, eg https://a.com,https://b.com; empty (default) disables CORS entirely").StringVar(&gcfg.CORS)
	kingpin.Flag("follow-symlinks", "follow symlinks that point outside the root directory (unsafe, default false)").BoolVar(&gcfg.FollowSymlinks)
	kingpin.Flag("readonly", "force upload and delete off, overriding every other setting including .ghs.yml").BoolVar(&gcfg.ReadOnly)

	kingpin.Parse() // first parse conf

	if gcfg.Conf != nil {
		defer func() {
			kingpin.Parse() // command line priority high than conf
		}()
		ymlData, err := ioutil.ReadAll(gcfg.Conf)
		if err != nil {
			return err
		}
		return yaml.Unmarshal(ymlData, &gcfg)
	}
	return nil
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

func multiBasicAuth(auths []string) func(http.Handler) http.Handler {
	userPassMap := make(map[string]string)
	for _, auth := range auths {
		userpass := strings.SplitN(auth, ":", 2)
		if len(userpass) == 2 {
			userPassMap[userpass[0]] = userpass[1]
		}
	}
	return httpauth.BasicAuth(httpauth.AuthOptions{
		Realm: "Restricted",
		AuthFunc: func(user, pass string, request *http.Request) bool {
			password, ok := userPassMap[user]
			if !ok {
				return false
			}
			givenPass := sha256.Sum256([]byte(pass))
			requiredPass := sha256.Sum256([]byte(password))
			return subtle.ConstantTimeCompare(givenPass[:], requiredPass[:]) == 1
		},
	})
}

func main() {
	if err := parseFlags(); err != nil {
		log.Fatal(err)
	}
	if gcfg.Debug {
		data, _ := yaml.Marshal(gcfg)
		fmt.Printf("--- config ---\n%s\n", string(data))
	}
	log.SetFlags(log.Lshortfile | log.LstdFlags)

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

	hdlr = accesslog.NewLoggingHandler(hdlr, logger)

	// CORS is off unless origins were explicitly configured, and it is wrapped
	// *inside* the auth middleware below so that OPTIONS is authenticated too.
	if origins := parseCORSOrigins(gcfg.CORS); len(origins) > 0 {
		log.Printf("CORS enabled for origins: %v", origins)
		hdlr = corsMiddleware(origins)(hdlr)
	}

	// HTTP Basic Authentication
	switch gcfg.Auth.Type {
	case "":
		// no authentication
	case "http":
		hdlr = multiBasicAuth(gcfg.Auth.HTTP)(hdlr)
	default:
		log.Fatalf("unsupported --auth-type %s, only \"http\" (basic auth) is supported", strconv.Quote(gcfg.Auth.Type))
	}

	if gcfg.XHeaders {
		hdlr = handlers.ProxyHeaders(hdlr)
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
		data, _ := json.Marshal(map[string]interface{}{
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
