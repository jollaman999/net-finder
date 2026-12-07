package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/install"
	"net-finder/internal/logx"
)

// checkResult is what the last look at the releases found. The Update tab
// draws it rather than asking GitHub every time it is opened.
type checkResult struct {
	At         time.Time
	Tag        string
	Newer      bool
	Comparable bool
	Problem    string
	Notes      []install.ReleaseNote
}

// keptLook is a checkResult as it is written into the config folder, so a
// restart shows it again. Newer is left out: the version running after a
// restart may be the release the look found, so it is worked out again.
type keptLook struct {
	At         time.Time    `json:"checkedAt"`
	Tag        string       `json:"latest"`
	Comparable bool         `json:"comparable"`
	Problem    string       `json:"problem"`
	Notes      []updateNote `json:"notes"`
}

// updateNote is the notes of one release as GET /api/update answers them.
// Body is Markdown, to be shown as text.
type updateNote struct {
	Tag         string     `json:"tag"`
	PublishedAt *time.Time `json:"publishedAt"`
	Body        string     `json:"body"`
	URL         string     `json:"url"`
}

// updateView is what GET /api/update answers.
type updateView struct {
	Version  string `json:"version"`
	DevBuild bool   `json:"devBuild"`
	// Latest, Newer, Comparable, Problem and Notes are what the look at
	// CheckedAt found; CheckedAt is null where nothing has looked yet.
	// Problem is why that look failed, which is not "up to date".
	Latest     string       `json:"latest"`
	Newer      bool         `json:"newer"`
	Comparable bool         `json:"comparable"`
	CheckedAt  *time.Time   `json:"checkedAt"`
	Problem    string       `json:"problem"`
	Notes      []updateNote `json:"notes"`
	// Installable says this process runs as the registered systemd service,
	// the only place an update can be installed from.
	Installable bool `json:"installable"`
	// InstallProblem is why the last install started from here did not go
	// through, empty where none has failed or another has been started.
	InstallProblem string `json:"installProblem"`
	// InstallRunning says an install is out now: one started from here, or
	// one holding the install lock, such as -install typed at a terminal.
	InstallRunning bool `json:"installRunning"`
}

// UpdateHandler serves the Update tab of Settings: /api/update,
// /api/update/check and /api/update/install. Whether to look and whether to
// install on its own are settings the loop in main reads; this answers what is
// known and does what a press asks for.
type UpdateHandler struct {
	version     string
	installable bool
	// check reads the newest release and start runs the install; lockHeld
	// says whether an install holds the lock. They are handed in so a test
	// drives them without the network or a service manager.
	check    func(ctx context.Context, version string) (install.Latest, error)
	start    func() error
	lockHeld func() bool

	mu   sync.Mutex
	last *checkResult
	keep func(saved []byte)
	// keepMu keeps two looks that end together from writing over each other.
	keepMu sync.Mutex
	// installing is up from the moment an install is handed to start until
	// InstallEnded, so one install this process started is out at a time.
	// An install that goes through ends with a restart that ends this
	// process, flag and all.
	installing     bool
	installProblem string
	// begun stays up once an install has been begun here; a reason read off
	// the disk about one before it is then not the last one's.
	begun bool
}

// NewUpdateHandler makes the handler. version is what this process runs,
// installable whether it runs as the registered service.
func NewUpdateHandler(version string, installable bool,
	check func(context.Context, string) (install.Latest, error), start func() error, lockHeld func() bool) *UpdateHandler {
	return &UpdateHandler{version: version, installable: installable, check: check, start: start, lockHeld: lockHeld}
}

func (h *UpdateHandler) view() updateView {
	held := h.lockHeld != nil && h.lockHeld()

	h.mu.Lock()
	defer h.mu.Unlock()

	v := h.version
	if v == "" {
		v = "dev"
	}

	view := updateView{Version: v, DevBuild: install.DevBuild, Installable: h.installable,
		InstallProblem: h.installProblem, InstallRunning: h.installing || held, Notes: []updateNote{}}

	if h.last != nil {
		at := h.last.At
		view.CheckedAt = &at
		view.Latest = h.last.Tag
		view.Newer = h.last.Newer
		view.Comparable = h.last.Comparable
		view.Problem = h.last.Problem
		view.Notes = updateNotes(h.last.Notes)
	}

	return view
}

func updateNotes(notes []install.ReleaseNote) []updateNote {
	answer := make([]updateNote, 0, len(notes))

	for _, n := range notes {
		var published *time.Time
		if !n.Published.IsZero() {
			p := n.Published
			published = &p
		}

		answer = append(answer, updateNote{Tag: n.Tag, PublishedAt: published, Body: n.Body, URL: n.URL})
	}

	return answer
}

func releaseNotes(notes []updateNote) []install.ReleaseNote {
	answer := make([]install.ReleaseNote, 0, len(notes))

	for _, n := range notes {
		note := install.ReleaseNote{Tag: n.Tag, Body: n.Body, URL: n.URL}
		if n.PublishedAt != nil {
			note.Published = *n.PublishedAt
		}

		answer = append(answer, note)
	}

	return answer
}

// Look reads the newest release and keeps what it found. The loop in main
// and POST /api/update/check both land here, so the tab shows what the timer
// found and a press moves it on.
func (h *UpdateHandler) Look(ctx context.Context) {
	latest, err := h.check(ctx, h.version)

	result := checkResult{At: time.Now()}

	if err != nil {
		result.Problem = err.Error()

		logx.Warnf("Update check: %v", err)
	} else {
		result.Tag = latest.Tag
		result.Newer = latest.Newer
		result.Comparable = latest.Comparable
		result.Notes = latest.Notes

		logx.Infof("Update check: running %s, latest release %s (newer %v, comparable %v, %d release notes)",
			h.version, latest.Tag, latest.Newer, latest.Comparable, len(latest.Notes))

		if latest.NotesErr != nil {
			logx.Warnf("Update check: %v", latest.NotesErr)
		}
	}

	h.mu.Lock()
	h.last = &result
	h.mu.Unlock()

	h.keepLast()
}

// KeepLooks hands keep what every look from here on found, as a keptLook,
// for main to write into the config folder. RestoreLook reads it back.
func (h *UpdateHandler) KeepLooks(keep func(saved []byte)) {
	h.mu.Lock()
	h.keep = keep
	h.mu.Unlock()
}

func (h *UpdateHandler) keepLast() {
	h.keepMu.Lock()
	defer h.keepMu.Unlock()

	h.mu.Lock()
	keep := h.keep
	last := h.last
	h.mu.Unlock()

	if keep == nil || last == nil {
		return
	}

	saved, err := json.Marshal(keptLook{
		At:         last.At,
		Tag:        last.Tag,
		Comparable: last.Comparable,
		Problem:    last.Problem,
		Notes:      updateNotes(last.Notes),
	})
	if err != nil {
		return
	}

	keep(saved)
}

// RestoreLook takes in a look an earlier process kept, working out again
// against the version running now whether it is newer and which notes go
// with it. A look this process has made already wins. Nothing read back
// starts an install: the loop installs on its own only on a look it has just
// made.
func (h *UpdateHandler) RestoreLook(saved []byte) error {
	var kept keptLook

	if err := json.Unmarshal(saved, &kept); err != nil {
		return fmt.Errorf("it is not a look that was kept: %w", err)
	}

	if kept.At.IsZero() {
		return errors.New("it names no time it was found at")
	}

	if kept.Problem == "" && kept.Tag == "" {
		return errors.New("it names neither a release nor why none was read")
	}

	result := checkResult{At: kept.At, Problem: kept.Problem}

	if kept.Problem == "" {
		result.Tag = kept.Tag
		result.Newer, result.Comparable = install.Newer(h.version, kept.Tag)
		result.Notes = install.NotesFor(h.version, kept.Tag, releaseNotes(kept.Notes))
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.last == nil {
		h.last = &result
	}

	return nil
}

// NewerAvailable reports whether the last look read a release that compares
// with what runs and is after it: the one condition an install may start on.
func (h *UpdateHandler) NewerAvailable() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.last != nil && h.last.Problem == "" && h.last.Comparable && h.last.Newer
}

// StartInstall runs the install without a request behind it, for the loop
// when update.autoInstall is on. That setting, which takes the account
// password to turn on, stands in for the password a press gives.
func (h *UpdateHandler) StartInstall() error {
	if !h.beginInstall() {
		return fmt.Errorf("an install started from this process has not ended yet: %w", install.ErrInstallRunning)
	}

	return h.handOver()
}

// handOver runs start with the flag up and brings it down again where start
// handed nothing over, a panic included.
func (h *UpdateHandler) handOver() error {
	handed := false

	defer func() {
		if !handed {
			h.InstallEnded("")
		}
	}()

	err := h.start()
	handed = err == nil

	return err
}

func (h *UpdateHandler) beginInstall() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.installing {
		return false
	}

	h.installing = true
	h.begun = true
	h.installProblem = ""

	return true
}

// InstallEnded says the install handed to start ended without ending this
// process, with why where it left a reason, so another may be started.
func (h *UpdateHandler) InstallEnded(problem string) {
	h.mu.Lock()
	h.installing = false
	h.installProblem = problem
	h.mu.Unlock()
}

// InstallEndedBefore says why an install that ended before this process
// started did not go through. An install that fails after stopping the
// service starts it again, and this process is the only one left to say why.
// It is ignored once an install has been begun here.
func (h *UpdateHandler) InstallEndedBefore(problem string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.begun {
		return
	}

	h.installProblem = problem
}

// updateError answers a refusal with the message and a code the page can
// tell apart.
func updateError(w http.ResponseWriter, status int, code string, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": code})
}

// register serves the three endpoints. They are the admin's (permitted).
func (h *UpdateHandler) register(mux *http.ServeMux, am *auth.Manager) {
	mux.HandleFunc("/api/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, h.view())
	})

	// A POST: it makes a request to another host, which a link or a
	// prefetch must not set off.
	mux.HandleFunc("/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.Look(r.Context())
		view := h.view()
		if view.Problem != "" {
			updateError(w, http.StatusBadGateway, "check_failed", view.Problem)
			return
		}
		writeJSON(w, view)
	})

	// The answer says the install started and never that it finished: it
	// ends by restarting the service, which ends this process.
	mux.HandleFunc("/api/update/install", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			AccountPassword string `json:"accountPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if !h.installable {
			updateError(w, http.StatusConflict, "not_installable",
				"net-finder is not running as the systemd service registered with -install, so an update cannot be installed from here")
			return
		}
		// A press where the last look found nothing newer would put the
		// same release in place again, or an older one over a newer build.
		if !h.NewerAvailable() {
			updateError(w, http.StatusConflict, "nothing_newer", "the last check found no newer release to install")
			return
		}
		if !reauth(w, r, am, body.AccountPassword) {
			return
		}
		if !h.beginInstall() {
			updateError(w, http.StatusConflict, "install_running", "an install is already running")
			return
		}
		logx.Warnf("Update install asked for by %q from %s: the newest release is installed and the service restarts at the end of it",
			sessionFrom(r).Username, clientIP(r))
		if err := h.handOver(); err != nil {
			logx.Errorf("Update install did not start: %v", err)
			if errors.Is(err, install.ErrInstallRunning) {
				updateError(w, http.StatusConflict, "install_running", err.Error())
				return
			}
			updateError(w, http.StatusInternalServerError, "install_failed", err.Error())
			return
		}
		writeJSON(w, h.view())
	})
}
