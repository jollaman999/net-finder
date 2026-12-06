package server

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"net-finder/internal/logx"
)

// defaultLogLines is how many lines /api/logs returns without ?lines=.
const defaultLogLines = 200

// registerLogs serves /api/logs (the last lines kept in memory) and
// /api/logs/download (the current log file, or the memory when there is
// no file).
func registerLogs(mux *http.ServeMux) {
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		n := defaultLogLines
		if s := r.URL.Query().Get("lines"); s != "" {
			v, err := strconv.Atoi(s)
			if err != nil {
				jsonError(w, http.StatusBadRequest, "lines must be a number")
				return
			}
			n = min(max(v, 1), logx.BufferLines)
		}
		file := map[string]any{"enabled": false, "path": "", "size": 0}
		if f := logx.File(); f != nil {
			file = map[string]any{"enabled": true, "path": f.Path(), "size": f.Size()}
		}
		writeJSON(w, map[string]any{
			"lines": logx.Lines(n),
			"max":   logx.BufferLines,
			"file":  file,
		})
	})

	mux.HandleFunc("/api/logs/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := "net-finder-" + time.Now().Format("20060102-150405") + ".log"
		setHeaders := func() {
			h := w.Header()
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
			h.Set("X-Content-Type-Options", "nosniff")
		}
		if lf := logx.File(); lf != nil {
			f, err := os.Open(lf.Path())
			if err == nil {
				defer f.Close()
				var fi os.FileInfo
				if fi, err = f.Stat(); err == nil {
					setHeaders()
					w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
					io.CopyN(w, f, fi.Size())
					return
				}
			}
			logx.Errorf("Log download: %v", err)
			jsonError(w, http.StatusInternalServerError, "could not read the log file")
			return
		}
		setHeaders()
		var b strings.Builder
		for _, e := range logx.Lines(logx.BufferLines) {
			b.WriteString(e.Line())
		}
		io.WriteString(w, b.String())
	})
}
