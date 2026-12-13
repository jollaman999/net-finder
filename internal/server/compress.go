package server

import (
	"bytes"
	"compress/gzip"
	"maps"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// minGzipBytes is the smallest answer that is sent gzipped. A shorter one
// gains little and costs a compressor; it goes out as it is.
const minGzipBytes = 1024

var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

// gzipResponses sends the JSON and HTML answers of 1 KiB or more gzipped
// to a client that accepts gzip. Every other answer, and every answer to a
// client that does not, goes out as the handler wrote it.
func gzipResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if !acceptsGzip(r) {
			next.ServeHTTP(w, r)
			return
		}
		g := &gzipWriter{rw: w, head: r.Method == http.MethodHead}
		next.ServeHTTP(g, r)
		g.finish()
	})
}

// acceptsGzip says whether the Accept-Encoding of r lists gzip with a
// weight above zero.
func acceptsGzip(r *http.Request) bool {
	for _, line := range r.Header.Values("Accept-Encoding") {
		for part := range strings.SplitSeq(line, ",") {
			coding, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
				continue
			}
			q := 1.0
			for p := range strings.SplitSeq(params, ";") {
				k, v, ok := strings.Cut(p, "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
					continue
				}
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					f = 0
				}
				q = f
			}
			return q > 0
		}
	}
	return false
}

// compressible says whether an answer of Content-Type ct is worth gzipping.
func compressible(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mt == "application/json" || mt == "text/html"
}

// gzipWriter holds back the first minGzipBytes of an answer and then
// decides: a JSON or HTML answer that reaches that size is gzipped, any
// other goes out unchanged. The gzipped bytes are kept until the handler
// returns, so the answer carries their Content-Length, unless the handler
// flushes, which sends them on as they come.
type gzipWriter struct {
	rw     http.ResponseWriter
	head   bool
	status int
	header http.Header // the header as it stood at WriteHeader or the first Write
	buf    []byte      // the start of the answer, while undecided

	decided bool
	gz      *gzip.Writer // set when the answer is gzipped
	out     bytes.Buffer // gzipped bytes not sent yet
	stream  bool         // the header is sent: gzipped bytes go straight out
}

func (g *gzipWriter) Header() http.Header { return g.rw.Header() }

// Unwrap lets http.ResponseController reach the connection's writer for
// what gzipWriter does not handle itself.
func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.rw }

// WriteHeader holds the status back until decide. As net/http does, only the
// first call counts, and the header is taken as it stands at that call.
func (g *gzipWriter) WriteHeader(code int) {
	if code < 200 || (g.decided && g.gz == nil) {
		g.rw.WriteHeader(code)
		return
	}
	g.setStatus(code)
}

func (g *gzipWriter) setStatus(code int) {
	if g.status == 0 {
		g.status = code
		g.header = g.rw.Header().Clone()
	}
}

// Write holds the start of the answer back until decide. A first Write
// with no WriteHeader before it sets 200, as net/http does, so a later
// WriteHeader changes nothing.
func (g *gzipWriter) Write(p []byte) (int, error) {
	if !g.decided {
		g.setStatus(http.StatusOK)
		g.buf = append(g.buf, p...)
		if len(g.buf) >= minGzipBytes {
			g.decide()
		}
		return len(p), nil
	}
	if g.gz != nil {
		return g.gz.Write(p)
	}
	return g.rw.Write(p)
}

// Flush sends what was written so far. An answer still short of
// minGzipBytes goes out unchanged.
func (g *gzipWriter) Flush() {
	if !g.decided {
		g.decide()
	}
	if g.gz != nil {
		if !g.stream {
			g.stream = true
			g.sendHeader()
			g.rw.Write(g.out.Bytes())
			g.out.Reset()
		}
		g.gz.Flush()
	}
	http.NewResponseController(g.rw).Flush()
}

// decide picks gzip or not for the answer held in buf and passes buf on.
func (g *gzipWriter) decide() {
	g.decided = true
	h := g.rw.Header()
	if g.header != nil {
		clear(h)
		maps.Copy(h, g.header)
	}
	ct := h.Get("Content-Type")
	if _, set := h["Content-Type"]; !set && len(g.buf) > 0 {
		ct = http.DetectContentType(g.buf)
	}
	status := g.status
	if status == 0 {
		status = http.StatusOK
	}
	if len(g.buf) < minGzipBytes || g.head || !compressible(ct) ||
		status == http.StatusNoContent || status == http.StatusNotModified || status == http.StatusPartialContent ||
		h.Get("Content-Encoding") != "" || h.Get("Content-Range") != "" {
		if g.status != 0 {
			g.rw.WriteHeader(g.status)
		}
		if len(g.buf) > 0 {
			g.rw.Write(g.buf)
		}
		g.buf = nil
		return
	}
	h.Set("Content-Type", ct)
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	g.status = status
	g.header = h.Clone()
	g.gz = gzipWriters.Get().(*gzip.Writer)
	g.gz.Reset(gzipSink{g})
	g.gz.Write(g.buf)
	g.buf = nil
}

// finish ends the answer once the handler has returned.
func (g *gzipWriter) finish() {
	if !g.decided {
		g.decide()
	}
	if g.gz == nil {
		return
	}
	g.gz.Close()
	g.gz.Reset(nil)
	gzipWriters.Put(g.gz)
	g.gz = nil
	if g.stream {
		return
	}
	g.header.Set("Content-Length", strconv.Itoa(g.out.Len()))
	g.sendHeader()
	g.rw.Write(g.out.Bytes())
}

// sendHeader sends the status and the header of a gzipped answer as they
// stood when it was decided; later changes count for nothing, as in net/http.
func (g *gzipWriter) sendHeader() {
	h := g.rw.Header()
	clear(h)
	maps.Copy(h, g.header)
	g.rw.WriteHeader(g.status)
}

// gzipSink is where the compressor of a gzipWriter writes: held in out
// until the header is sent, then straight to the connection.
type gzipSink struct{ g *gzipWriter }

func (s gzipSink) Write(p []byte) (int, error) {
	if s.g.stream {
		return s.g.rw.Write(p)
	}
	return s.g.out.Write(p)
}
