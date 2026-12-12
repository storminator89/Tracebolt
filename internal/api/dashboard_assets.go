package api

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Only the public, content-hashed JS and CSS created by the dashboard build
// have precompressed representations. No live data or session-specific bytes.
var dashboardAsset = regexp.MustCompile(`^/assets/[\w.-]+-[\w-]{8}\.(js|css)$`)
var encodingQuality = regexp.MustCompile(`(?i)^q=(0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)$`)

func preferDashboardGzip(headers []string) bool {
	gzip, wildcard, identity := -1.0, -1.0, -1.0
	for _, line := range headers {
		for _, entry := range strings.Split(line, ",") {
			coding, parameter, weighted := strings.Cut(strings.TrimSpace(entry), ";")
			q := 1.0
			if weighted {
				match := encodingQuality.FindStringSubmatch(strings.TrimSpace(parameter))
				if match == nil {
					return false
				}
				q, _ = strconv.ParseFloat(match[1], 64)
			}
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip":
				if gzip >= 0 {
					return false
				}
				gzip = q
			case "*":
				wildcard = q
			case "identity":
				identity = q
			}
		}
	}
	if gzip < 0 {
		gzip = wildcard
	}
	return gzip > 0 && gzip >= identity
}

// Called only after static has resolved the original inside the web root.
// Range requests keep their original byte offsets. Missing or older sidecars
// are normal for a watch build or a previous release.
func serveDashboardAsset(w http.ResponseWriter, r *http.Request, actual, relative string, original os.FileInfo) bool {
	if !dashboardAsset.MatchString(r.URL.Path) || "/"+filepath.ToSlash(relative) != r.URL.Path {
		return false
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if r.Header.Get("Range") != "" || !preferDashboardGzip(r.Header.Values("Accept-Encoding")) {
		return false
	}
	compressed := actual + ".gz"
	info, err := os.Lstat(compressed)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() >= original.Size() || info.ModTime().Before(original.ModTime()) {
		return false
	}
	file, err := os.Open(compressed)
	if err != nil {
		return false
	}
	defer file.Close()
	if current, err := file.Stat(); err != nil || !os.SameFile(info, current) {
		return false
	}
	contentType := "text/javascript; charset=utf-8"
	if filepath.Ext(actual) == ".css" {
		contentType = "text/css; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	http.ServeContent(w, r, original.Name(), info.ModTime(), file)
	return true
}
