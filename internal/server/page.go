package server

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// pageWriteTimeout bounds sending the page. It is served without a session,
// and it is larger than the socket buffers: a client that asks for it and
// does not read it would otherwise hold a connection open without end. The
// API has no such bound (a log download may take long) but needs a session.
var pageWriteTimeout = 2 * time.Minute

// gzippedPage is web/index.html gzipped, done once: compressing it for every
// request let anyone who can reach the port keep a core busy.
var gzippedPage = sync.OnceValue(func() []byte {
	page, err := webFS.ReadFile("web/index.html")
	if err != nil {
		return nil
	}
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if _, err := zw.Write(page); err != nil {
		return nil
	}
	if err := zw.Close(); err != nil {
		return nil
	}
	return b.Bytes()
})

// pageHandler serves the web UI, from gzippedPage to a client that takes
// gzip.
func pageHandler() (http.Handler, error) {
	web, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	files := http.FileServer(http.FS(web))
	return noCacheHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(pageWriteTimeout))
		zipped := gzippedPage()
		if r.URL.Path != "/" || r.Method != http.MethodGet || r.Header.Get("Range") != "" || zipped == nil || !acceptsGzip(r) {
			files.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(zipped)))
		w.Write(zipped)
	})), nil
}
