package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/collect"
	"net-finder/internal/logx"
	"net-finder/internal/sshtarget"
)

// sshTargetAPI serves the SSH targets of the SSH collection tab. Every path
// is the admin's (permitted names none of them). The secrets go in and never
// come out: an answer says only whether each is stored. Sending a stored
// secret somewhere new, and trusting or forgetting a host key, take the
// account password again (see repointNeedsReauth).
type sshTargetAPI struct {
	st *sshtarget.Store
	am *auth.Manager
	// coll is the collection from the targets; nil where none runs. It is
	// told of every change to the targets.
	coll sshCollector
}

// sshCollector is what the API needs of collect.Manager.
type sshCollector interface {
	Status(id uint) (collect.Status, bool)
	Test(ctx context.Context, id uint) (collect.TestResult, error)
	Reload()
}

func (a *sshTargetAPI) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/ssh-targets", a.collection)
	mux.HandleFunc("/api/ssh-targets/{id}", a.item)
	mux.HandleFunc("/api/ssh-targets/{id}/host-key", a.hostKey)
	mux.HandleFunc("/api/ssh-targets/{id}/test", a.test)
}

// reload has the collection read the targets again after a change.
func (a *sshTargetAPI) reload() {
	if a.coll != nil {
		a.coll.Reload()
	}
}

// sshTargetStatus is where the connection to a target stands (see
// collect.Status). State is "stopped" where no collection runs.
type sshTargetStatus struct {
	State    string    `json:"state"`
	Message  string    `json:"message"`
	Kind     string    `json:"kind"`
	Vendor   string    `json:"vendor"`
	Root     bool      `json:"root"`
	Arch     string    `json:"arch"`
	Hosts    int       `json:"hosts"`
	LastSeen time.Time `json:"lastSeen,omitzero"`
	Since    time.Time `json:"since,omitzero"`
}

func (a *sshTargetAPI) status(id uint) sshTargetStatus {
	if a.coll == nil {
		return sshTargetStatus{State: collect.StateStopped}
	}
	s, ok := a.coll.Status(id)
	if !ok {
		return sshTargetStatus{State: collect.StateStopped}
	}
	return sshTargetStatus{State: s.State, Message: s.Message, Kind: s.Kind, Vendor: s.Vendor, Root: s.Root,
		Arch: s.Arch, Hosts: s.Hosts, LastSeen: s.LastSeen, Since: s.Since}
}

// sshTargetView is a target as the API hands it out. The fields are written
// out rather than embedding sshtarget.Target, so a field added to the row
// reaches no client until it is added here.
type sshTargetView struct {
	ID                        uint            `json:"id"`
	Name                      string          `json:"name"`
	Address                   string          `json:"address"`
	Port                      int             `json:"port"`
	User                      string          `json:"user"`
	Kind                      string          `json:"kind"`
	Enabled                   bool            `json:"enabled"`
	Description               string          `json:"description"`
	PasswordSet               bool            `json:"passwordSet"`
	KeySet                    bool            `json:"keySet"`
	PassphraseSet             bool            `json:"passphraseSet"`
	HostKeyFingerprint        string          `json:"hostKeyFingerprint"`
	PendingHostKeyFingerprint string          `json:"pendingHostKeyFingerprint"`
	Jumps                     []uint          `json:"jumps"`
	Status                    sshTargetStatus `json:"status"`
	CreatedAt                 time.Time       `json:"createdAt"`
	UpdatedAt                 time.Time       `json:"updatedAt"`
}

func sshTargetViewOf(t sshtarget.Target, jumps []uint, status sshTargetStatus) sshTargetView {
	if jumps == nil {
		jumps = []uint{}
	}
	return sshTargetView{
		ID: t.ID, Name: t.Name, Address: t.Address, Port: t.Port, User: t.User, Kind: t.Kind,
		Enabled: t.Enabled, Description: t.Description,
		PasswordSet: t.PasswordSet(), KeySet: t.KeySet(), PassphraseSet: t.PassphraseSet(),
		HostKeyFingerprint:        sshtarget.Fingerprint(t.HostKey),
		PendingHostKeyFingerprint: sshtarget.Fingerprint(t.PendingHostKey),
		Jumps:                     jumps,
		Status:                    status,
		CreatedAt:                 t.CreatedAt,
		UpdatedAt:                 t.UpdatedAt,
	}
}

// sshTargetBody is what POST and PUT take. An empty secret on a PUT keeps
// the stored one; its clear flag removes it. Enabled left out is on for a new
// target and unchanged on a PUT, and so are Jumps (none for a new target).
// CurrentPassword is the account password a PUT needs when it keeps a
// stored secret for another server (see repointNeedsReauth).
type sshTargetBody struct {
	Name               string  `json:"name"`
	Address            string  `json:"address"`
	Port               int     `json:"port"`
	User               string  `json:"user"`
	Kind               string  `json:"kind"`
	Enabled            *bool   `json:"enabled"`
	Description        string  `json:"description"`
	Password           string  `json:"password"`
	PrivateKey         string  `json:"privateKey"`
	KeyPassphrase      string  `json:"keyPassphrase"`
	ClearPassword      bool    `json:"clearPassword"`
	ClearPrivateKey    bool    `json:"clearPrivateKey"`
	ClearKeyPassphrase bool    `json:"clearKeyPassphrase"`
	Jumps              *[]uint `json:"jumps"`
	CurrentPassword    string  `json:"currentPassword"`
}

func (b sshTargetBody) input(enabled bool) sshtarget.Input {
	if b.Enabled != nil {
		enabled = *b.Enabled
	}
	return sshtarget.Input{
		Name: b.Name, Address: b.Address, Port: b.Port, User: b.User, Kind: b.Kind,
		Enabled: enabled, Description: b.Description,
		Password: b.Password, PrivateKey: b.PrivateKey, KeyPassphrase: b.KeyPassphrase,
		ClearPassword: b.ClearPassword, ClearPrivateKey: b.ClearPrivateKey, ClearKeyPassphrase: b.ClearKeyPassphrase,
		Jumps: b.Jumps,
	}
}

func decodeSSHTargetBody(w http.ResponseWriter, r *http.Request) (sshTargetBody, bool) {
	var b sshTargetBody
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON")
		return b, false
	}
	return b, true
}

func (a *sshTargetAPI) collection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := a.st.List()
		if err != nil {
			a.fail(w, "Reading the SSH targets", err)
			return
		}
		routes, err := a.st.AllJumps()
		if err != nil {
			a.fail(w, "Reading the SSH targets", err)
			return
		}
		out := make([]sshTargetView, len(list))
		for i, t := range list {
			out[i] = sshTargetViewOf(t, routes[t.ID], a.status(t.ID))
		}
		writeJSON(w, out)
	case http.MethodPost:
		b, ok := decodeSSHTargetBody(w, r)
		if !ok {
			return
		}
		t, err := a.st.Create(b.input(true))
		if err != nil {
			a.refuse(w, "Adding an SSH target", err)
			return
		}
		logx.Infof("SSH target %q (%s) added by %q", t.Name, t.Addr(), sessionFrom(r).Username)
		a.reload()
		a.answer(w, t)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *sshTargetAPI) item(w http.ResponseWriter, r *http.Request) {
	id, ok := sshTargetID(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		t, err := a.st.Get(id)
		if err != nil {
			a.refuse(w, "Reading an SSH target", err)
			return
		}
		a.answer(w, t)
	case http.MethodPut:
		b, ok := decodeSSHTargetBody(w, r)
		if !ok {
			return
		}
		cur, err := a.st.Get(id)
		if err != nil {
			a.refuse(w, "Saving an SSH target", err)
			return
		}
		jumps, err := a.st.Jumps(id)
		if err != nil {
			a.fail(w, "Saving an SSH target", err)
			return
		}
		if repointNeedsReauth(cur, jumps, b) && !reauth(w, r, a.am, b.CurrentPassword) {
			return
		}
		t, err := a.st.Update(id, b.input(cur.Enabled))
		if err != nil {
			a.refuse(w, "Saving an SSH target", err)
			return
		}
		logx.Infof("SSH target %q (%s) changed by %q", t.Name, t.Addr(), sessionFrom(r).Username)
		a.reload()
		a.answer(w, t)
	case http.MethodDelete:
		t, err := a.st.Get(id)
		if err == nil {
			err = a.st.Delete(id)
		}
		if err != nil {
			a.refuse(w, "Deleting an SSH target", err)
			return
		}
		logx.Infof("SSH target %q (%s) deleted by %q", t.Name, t.Addr(), sessionFrom(r).Username)
		a.reload()
		writeJSON(w, map[string]string{"status": "ok"})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// hostKey approves the host key waiting on a target (POST, with the
// fingerprint the person compared) or forgets the trusted and the waiting
// key (DELETE). Both take the account password: a key trusted is a server
// the stored secrets are sent to.
func (a *sshTargetAPI) hostKey(w http.ResponseWriter, r *http.Request) {
	id, ok := sshTargetID(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var b struct {
		Fingerprint     string `json:"fingerprint"`
		CurrentPassword string `json:"currentPassword"`
	}
	// A DELETE may come without a body; it then lacks the password.
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil && (r.Method == http.MethodPost || !errors.Is(err, io.EOF)) {
		jsonError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if _, err := a.st.Get(id); err != nil {
		a.refuse(w, "Changing the host key of an SSH target", err)
		return
	}
	if !reauth(w, r, a.am, b.CurrentPassword) {
		return
	}
	var (
		err  error
		done string
	)
	if r.Method == http.MethodPost {
		err = a.st.ApproveHostKey(id, b.Fingerprint)
		done = "approved"
	} else {
		err = a.st.ClearHostKey(id)
		done = "cleared"
	}
	if err != nil {
		a.refuse(w, "Changing the host key of an SSH target", err)
		return
	}
	a.reload()
	t, err := a.st.Get(id)
	if err != nil {
		a.refuse(w, "Reading an SSH target", err)
		return
	}
	if done == "approved" {
		logx.Infof("Host key %s of SSH target %q (%s) approved by %q", sshtarget.Fingerprint(t.HostKey), t.Name, t.Addr(), sessionFrom(r).Username)
	} else {
		logx.Infof("Host key of SSH target %q (%s) cleared by %q", t.Name, t.Addr(), sessionFrom(r).Username)
	}
	a.answer(w, t)
}

// test connects to a target once (POST) and answers what it found: its
// kind, what runs there and how far the account goes. A host key that is not
// approved is stored as waiting, as the collection does.
func (a *sshTargetAPI) test(w http.ResponseWriter, r *http.Request) {
	id, ok := sshTargetID(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.coll == nil {
		jsonError(w, http.StatusServiceUnavailable, "the SSH collection is not running")
		return
	}
	t, err := a.st.Get(id)
	if err != nil {
		a.refuse(w, "Testing an SSH target", err)
		return
	}
	res, err := a.coll.Test(r.Context(), id)
	if err != nil {
		a.refuse(w, "Testing an SSH target", err)
		return
	}
	outcome := res.State
	if res.Message != "" {
		outcome += ": " + res.Message
	}
	logx.Infof("SSH target %q (%s) tested by %q: %s", t.Name, t.Addr(), sessionFrom(r).Username, outcome)
	writeJSON(w, res)
}

// repointNeedsReauth says whether a PUT of b on cur, whose jump route is jumps,
// takes the account password: it keeps a stored secret (sends none in its
// place and does not clear it) while it changes where that secret goes, the
// address, port, account or jump route. A secret sent anew is the sender's
// own, as with the SMTP password of an alert rule.
func repointNeedsReauth(cur sshtarget.Target, jumps []uint, b sshTargetBody) bool {
	kept := (cur.PasswordSet() && b.Password == "" && !b.ClearPassword) ||
		(cur.KeySet() && strings.TrimSpace(b.PrivateKey) == "" && !b.ClearPrivateKey) ||
		(cur.PassphraseSet() && b.KeyPassphrase == "" && !b.ClearKeyPassphrase)
	if !kept {
		return false
	}
	port := b.Port
	if port == 0 {
		port = sshtarget.DefaultPort
	}
	same := sameSSHHost(cur.Address, b.Address) && port == cur.Port && strings.TrimSpace(b.User) == cur.User &&
		(b.Jumps == nil || slices.Equal(*b.Jumps, jumps))
	return !same
}

// sameSSHHost says whether two addresses name the same host: IP addresses
// are compared as addresses, whatever way they are written, and host names
// without regard to the case of ASCII letters. Other bytes must match: Unicode
// case folding would take the Kelvin sign for a k.
func sameSSHHost(a, b string) bool {
	return sshHostKey(a) == sshHostKey(b)
}

func sshHostKey(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		v = v[1 : len(v)-1]
	}
	if ip := net.ParseIP(v); ip != nil {
		return ip.String()
	}
	b := []byte(v)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func sshTargetID(w http.ResponseWriter, r *http.Request) (uint, bool) {
	n, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil || n == 0 {
		jsonError(w, http.StatusNotFound, "no such SSH target")
		return 0, false
	}
	return uint(n), true
}

// answer writes the view of t with its jump route.
func (a *sshTargetAPI) answer(w http.ResponseWriter, t sshtarget.Target) {
	jumps, err := a.st.Jumps(t.ID)
	if err != nil {
		a.fail(w, "Reading an SSH target", err)
		return
	}
	writeJSON(w, sshTargetViewOf(t, jumps, a.status(t.ID)))
}

// refuse answers an error of the store: a value that cannot be saved is a
// 400 naming the field, a missing target a 404, a conflict a 409. Anything
// else is logged and answered as a 500.
func (a *sshTargetAPI) refuse(w http.ResponseWriter, doing string, err error) {
	var fe *sshtarget.FieldError
	switch {
	case errors.As(err, &fe):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": fe.Error(), "field": fe.Field})
	case errors.Is(err, sshtarget.ErrNotFound):
		jsonError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, sshtarget.ErrInUse), errors.Is(err, sshtarget.ErrNoPendingKey),
		errors.Is(err, sshtarget.ErrFingerprintMismatch), errors.Is(err, sshtarget.ErrChanged):
		jsonError(w, http.StatusConflict, err.Error())
	default:
		a.fail(w, doing, err)
	}
}

func (a *sshTargetAPI) fail(w http.ResponseWriter, doing string, err error) {
	logx.Errorf("%s: %v", doing, err)
	jsonError(w, http.StatusInternalServerError, "could not read or store the SSH targets; see the log")
}
