package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestConcurrentListingAndIndexRebuild exercises, under -race, the three shared
// structures that used to be touched without any synchronization:
//
//   - s.indexes, wholesale replaced by the background indexer while handlers
//     range over it (findIndex / historyDirSize)
//   - the global reCache map of compiled .ghs.yml regexes (canAccess)
//   - the global dirInfoSize cache and the _tmpls template cache
//
// Before the fix this test reports data races; an unsynchronized map write can
// also escalate to a "concurrent map writes" fatal error that kills the whole
// process.
func TestConcurrentListingAndIndexRebuild(t *testing.T) {
	root := t.TempDir()

	ghsConf := "upload: false\ndelete: false\naccessTables:\n- regex: \"^secret\"\n  allow: false\n- regex: \".*\"\n  allow: true\n"
	if err := os.WriteFile(filepath.Join(root, YAMLCONF), []byte(ghsConf), 0644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		dir := filepath.Join(root, fmt.Sprintf("dir%d", i))
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("hello world"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// noIndex=true keeps the periodic indexer off; this test drives makeIndex
	// itself so the race window is hit reliably instead of once per 10 minutes.
	s := NewHTTPStaticServer(root, true)

	var indexer sync.WaitGroup
	var workers sync.WaitGroup
	stop := make(chan struct{})

	indexer.Add(1)
	go func() {
		defer indexer.Done()
		for {
			select {
			case <-stop:
				return
			default:
				s.makeIndex()
			}
		}
	}()

	targets := []string{"/?json=true", "/?search=file", "/dir1/?json=true", "/"}
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for j := 0; j < 40; j++ {
				target := targets[(worker+j)%len(targets)]
				recorder := httptest.NewRecorder()
				s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
				if recorder.Code != http.StatusOK {
					t.Errorf("GET %s = %d, want 200", target, recorder.Code)
					return
				}
			}
		}(i)
	}

	// Wait for the request workers, then stop the indexer.
	workers.Wait()
	close(stop)
	indexer.Wait()
}
