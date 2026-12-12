package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDashboardEncoding(t *testing.T) {
	for h, want := range map[string]bool{
		"": false, "br, deflate": false, "br, GZip": true, "*": true,
		"gzip;q=0,*": false, "gzip; q=0.25, identity;q=0.5": false,
		"gzip;q=0.8, br": true, "gzip;q=0.000": false,
		"gzip;q=bad": false, "gzip;q=1.1": false, "gzip, gzip;q=0": false,
	} {
		if preferDashboardGzip([]string{h}) != want {
			t.Errorf("unexpected negotiation for %q", h)
		}
	}
}

func TestDashboardAssets(t *testing.T) {
	root := t.TempDir()
	s := &Server{web: root}
	if err := os.Mkdir(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("/* public fixture */\n"), 128)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	read := func(method, path, coding, ranges string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Accept-Encoding", coding)
		req.Header.Set("Range", ranges)
		w := httptest.NewRecorder()
		w.Header().Set("Cache-Control", "no-store")
		s.static(w, req)
		return w
	}
	for path, mime := range map[string]string{
		"/assets/ui-abCD123_.js":    "text/javascript; charset=utf-8",
		"/assets/logs-C3loT_C4.css": "text/css; charset=utf-8",
		"/assets/regular.js":        "", "/document.html": "", "/assets/config.json": "",
	} {
		p := filepath.Join(root, path)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read("GET", path, "gzip", "").Body.Bytes(), raw) {
			t.Fatal("missing sidecar")
		}
		if err := os.WriteFile(p+".gz", buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		w := read("GET", path, "gzip", "")
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cache policy changed")
		}
		if mime == "" {
			if w.Header().Get("Content-Encoding") != "" || !bytes.Equal(w.Body.Bytes(), raw) {
				t.Fatal("compressed an unrelated file")
			}
			continue
		}
		if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Vary") != "Accept-Encoding" || w.Header().Get("Content-Type") != mime {
			t.Fatal("invalid compressed headers")
		}
		gz, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(gz)
		if err != nil || !bytes.Equal(body, raw) {
			t.Fatal("changed public asset")
		}
		gz.Close()
		head := read("HEAD", path, "gzip", "")
		if head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(buf.Len()) {
			t.Fatal("invalid HEAD")
		}
		if read("GET", path+".gz", "", "").Code != http.StatusNotFound {
			t.Fatal("sidecar exposed")
		}
		if !bytes.Equal(read("GET", path, "gzip;q=0", "").Body.Bytes(), raw) {
			t.Fatal("identity")
		}
		r := read("GET", path, "gzip", "bytes=0-5")
		if r.Code != 206 || !bytes.Equal(r.Body.Bytes(), raw[:6]) {
			t.Fatal("bad range")
		}
		past := time.Now().Add(-time.Hour)
		if err := os.Chtimes(p+".gz", past, past); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read("GET", path, "gzip", "").Body.Bytes(), raw) {
			t.Fatal("stale sidecar")
		}
		if err := os.Rename(p+".gz", p+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p+".old", p+".gz"); err == nil && !bytes.Equal(read("GET", path, "gzip", "").Body.Bytes(), raw) {
			t.Fatal("followed a sidecar symlink")
		}
	}
}
