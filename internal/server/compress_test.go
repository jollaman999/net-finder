package server

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"net-finder/internal/models"
)

// rawGet sends a GET with the given Accept-Encoding through a client that
// does not undo gzip itself, and returns the answer and its body as sent.
func rawGet(t *testing.T, method, url, acceptEncoding string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	c := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, b
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// testHosts is a host list of n entries shaped like a scan's.
func testHosts(n int) []models.HostEntry {
	vendors := []string{"Cisco Systems, Inc", "Dell Inc.", "Hewlett Packard", "Intel Corporate", "Super Micro Computer, Inc.", "Raspberry Pi Trading Ltd"}
	hosts := make([]models.HostEntry, n)
	for i := range hosts {
		hosts[i] = models.HostEntry{
			IP:        fmt.Sprintf("127.%d.%d.%d", 16+i/65536, i/256%256, i%256),
			Hostname:  fmt.Sprintf("host-%04d.example.com", i),
			MAC:       fmt.Sprintf("00:1b:%02x:%02x:%02x:%02x", (i*7)%256, (i*13)%256, i/256%256, i%256),
			Vendor:    vendors[i%len(vendors)],
			Subnet:    fmt.Sprintf("127.%d.%d.0/24", 16+i/65536, i/256%256),
			IPVersion: 4,
		}
	}
	return hosts
}

func TestGzipResponses(t *testing.T) {
	big := strings.Repeat(`{"ip":"192.0.2.1","hostname":"host"},`, 200)
	mux := http.NewServeMux()
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, big)
	})
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/error", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, big)
	})
	mux.HandleFunc("/text", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(big)))
		io.WriteString(w, big)
	})
	mux.HandleFunc("/encoded", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, big)
	})
	mux.HandleFunc("/sniffed", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<!DOCTYPE html><html><body>"+big+"</body></html>")
	})
	mux.HandleFunc("/flushed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, big[:len(big)/2])
		http.NewResponseController(w).Flush()
		io.WriteString(w, big[len(big)/2:])
	})
	mux.HandleFunc("/flushed-small", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"status": "restarting"})
		http.NewResponseController(w).Flush()
	})
	webSub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", noCacheHandler(http.FileServer(http.FS(webSub))))
	ts := httptest.NewServer(gzipResponses(mux))
	t.Cleanup(ts.Close)

	page, err := fs.ReadFile(webFS, "web/index.html")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		path, method, accept string
		gzipped              bool
		status               int
		want                 string
	}{
		{"/big", "GET", "gzip, deflate, br", true, 200, big},
		{"/big", "GET", "", false, 200, big},
		{"/big", "GET", "deflate, br", false, 200, big},
		{"/big", "GET", "gzip;q=0, br", false, 200, big},
		{"/big", "GET", "br, GZIP ; q=0.5", true, 200, big},
		{"/small", "GET", "gzip", false, 200, "{\"status\":\"ok\"}\n"},
		{"/error", "GET", "gzip", true, 400, big},
		{"/text", "GET", "gzip", false, 200, big},
		{"/encoded", "GET", "gzip", false, 200, big},
		{"/sniffed", "GET", "gzip", true, 200, "<!DOCTYPE html><html><body>" + big + "</body></html>"},
		{"/flushed", "GET", "gzip", true, 200, big},
		{"/flushed-small", "GET", "gzip", false, 200, "{\"status\":\"restarting\"}\n"},
		{"/", "GET", "gzip", true, 200, string(page)},
		{"/", "GET", "", false, 200, string(page)},
		{"/", "HEAD", "gzip", false, 200, ""},
	}
	for _, tc := range tests {
		name := tc.method + " " + tc.path + " [" + tc.accept + "]"
		resp, body := rawGet(t, tc.method, ts.URL+tc.path, tc.accept)
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, tc.status)
		}
		if !strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
			t.Errorf("%s: Vary %q", name, resp.Header.Get("Vary"))
		}
		got := body
		if enc := resp.Header.Get("Content-Encoding"); tc.gzipped {
			if enc != "gzip" {
				t.Errorf("%s: Content-Encoding %q, want gzip", name, enc)
				continue
			}
			if len(body) >= len(tc.want) {
				t.Errorf("%s: gzipped %d bytes, not less than %d", name, len(body), len(tc.want))
			}
			got = gunzip(t, body)
		} else if enc != "" && tc.path != "/encoded" {
			t.Errorf("%s: Content-Encoding %q, want none", name, enc)
		}
		if string(got) != tc.want {
			t.Errorf("%s: body differs (%d bytes, want %d)", name, len(got), len(tc.want))
		}
		// A gzipped answer says how many gzipped bytes it has, except where
		// a flush sent them as they came; one sent as it is keeps the length
		// its handler set.
		if (tc.gzipped && tc.path != "/flushed") || tc.path == "/text" {
			if cl := resp.Header.Get("Content-Length"); cl != strconv.Itoa(len(body)) {
				t.Errorf("%s: Content-Length %q, body %d bytes", name, cl, len(body))
			}
		}
		if tc.path == "/flushed" && resp.Header.Get("Content-Length") != "" {
			t.Errorf("%s: Content-Length %q after a flush", name, resp.Header.Get("Content-Length"))
		}
		if strings.HasPrefix(tc.path, "/sniffed") || (tc.path == "/" && tc.method == "GET") {
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Errorf("%s: Content-Type %q", name, ct)
			}
		}
	}
}

func TestAcceptsGzip(t *testing.T) {
	for _, tc := range []struct {
		header []string
		want   bool
	}{
		{nil, false},
		{[]string{""}, false},
		{[]string{"gzip"}, true},
		{[]string{"gzip, deflate, br, zstd"}, true},
		{[]string{"br", "gzip"}, true},
		{[]string{"identity"}, false},
		{[]string{"x-gzip"}, false},
		{[]string{"gzip;q=0"}, false},
		{[]string{"gzip; q=0.0"}, false},
		{[]string{"gzip;q=0.001"}, true},
		{[]string{"gzip;q=nope"}, false},
		{[]string{"deflate;q=1, gzip;q=1.0"}, true},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		for _, h := range tc.header {
			r.Header.Add("Accept-Encoding", h)
		}
		if got := acceptsGzip(r); got != tc.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

// TestGzipHostList measures the host list of 5000 hosts as /api/hosts
// sends it, with and without gzip.
func TestGzipHostList(t *testing.T) {
	hosts := testHosts(5000)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/hosts", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, hosts) })
	ts := httptest.NewServer(gzipResponses(mux))
	t.Cleanup(ts.Close)

	plainResp, plain := rawGet(t, "GET", ts.URL+"/api/hosts", "")
	zResp, z := rawGet(t, "GET", ts.URL+"/api/hosts", "gzip, deflate, br")
	if plainResp.Header.Get("Content-Encoding") != "" || zResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding %q and %q", plainResp.Header.Get("Content-Encoding"), zResp.Header.Get("Content-Encoding"))
	}
	if !bytes.Equal(gunzip(t, z), plain) {
		t.Fatal("the gzipped host list is not the plain one")
	}
	t.Logf("5000 hosts: %d bytes plain, %d bytes gzipped (%.1f%%)", len(plain), len(z), 100*float64(len(z))/float64(len(plain)))
	if len(z)*5 > len(plain) {
		t.Errorf("gzipped %d bytes, more than a fifth of %d", len(z), len(plain))
	}
}

// TestGzipLateHeaderAsNetHTTP checks a WriteHeader or a header change that
// comes after the answer started counts as little with gzip as without:
// net/http ignores both.
func TestGzipLateHeaderAsNetHTTP(t *testing.T) {
	big := strings.Repeat(`{"ip":"192.0.2.1"},`, 200)
	late := func(body string, first int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if first != 0 {
				w.WriteHeader(first)
			}
			io.WriteString(w, body)
			w.WriteHeader(http.StatusInternalServerError)
			w.Header().Set("X-Late", "1")
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/small", late(`{"a":1}`, 0))
	mux.Handle("/big", late(big, 0))
	mux.Handle("/small-201", late(`{"a":1}`, http.StatusCreated))
	mux.Handle("/big-201", late(big, http.StatusCreated))
	ts := httptest.NewServer(gzipResponses(mux))
	t.Cleanup(ts.Close)

	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/small", 200}, {"/big", 200}, {"/small-201", 201}, {"/big-201", 201},
	} {
		for _, accept := range []string{"", "gzip"} {
			resp, _ := rawGet(t, "GET", ts.URL+tc.path, accept)
			if resp.StatusCode != tc.status || resp.Header.Get("X-Late") != "" {
				t.Errorf("%s [%s]: status %d X-Late %q, want %d and none", tc.path, accept, resp.StatusCode, resp.Header.Get("X-Late"), tc.status)
			}
		}
	}
}
