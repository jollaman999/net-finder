package collect

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/agentproto"
	"net-finder/internal/db"
	"net-finder/internal/models"
	"net-finder/internal/sshtarget"
)

const (
	testPassword  = "fake login words"    // hook:allow (a fake test password)
	wrongPassword = "not the login words" // hook:allow (a fake test password)
	fakeAgent     = "fake nf-agent program"
)

// The kinds of fake host.
const (
	fakeLinux   = "linux"
	fakeCisco   = "cisco"
	fakeUnknown = "unknown"
)

// fakeHost is an SSH server on 127.0.0.1 that plays a Linux machine (exec
// commands, an upload, nf-agent) or a network device (a shell on a pty).
type fakeHost struct {
	t      *testing.T
	addr   string
	signer ssh.Signer
	kind   string

	root    bool
	sudo    bool
	machine string
	// dropUname is how many `uname -sm` the host answers by dropping the
	// connection. linuxShell gives a Linux host a bash shell, and
	// refuseExec makes a device refuse exec requests.
	dropUname  int
	linuxShell bool
	refuseExec bool
	// getent is what host names resolve to on the host, both for
	// `getent ahosts` and for the connections it passes on as a jump host.
	// noGetent leaves the getent command out. noise is printed before what
	// `uname -sm` prints, as a login script would.
	getent   map[string][]string
	noGetent bool
	noise    string
	// aliveOnly makes nf-agent report no host: after the first Config it
	// writes an event of a type nobody knows, then an alive event every
	// aliveEvery until its input ends.
	aliveOnly bool
	// neverEnds is how many nf-agents say hello, end their output and then
	// leave their session open.
	neverEnds int
	// home is the home directory of the account. noexecTmp and noexecHome
	// make nf-agent copied to /tmp or to the home directory fail to run, as
	// on a mount with noexec: from a shell with status 126, through sudo
	// with status 1 and a message naming the file.
	home       string
	noexecTmp  bool
	noexecHome bool
	// oldAgent makes nf-agent say nothing of same-host requests in its
	// hello. sameHostVerdict is what it answers them with.
	oldAgent        bool
	sameHostVerdict string

	mu        sync.Mutex
	logins    int
	conns     int
	live      int
	execs     []string
	uploads   map[string][]byte
	agentCmds []string
	configs   []agentproto.Config
	sameHosts []agentproto.SameHostRequest
	shellCmds []string
	shells    int
	directs   []string
	removed   []string
}

func newFakeHost(t *testing.T, kind string) *fakeHost {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{t: t, addr: ln.Addr().String(), signer: signer, kind: kind, machine: "x86_64", home: "/home/ops", uploads: map[string][]byte{}}
	config := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			h.mu.Lock()
			h.logins++
			h.mu.Unlock()
			if string(pw) == testPassword {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		},
	}
	config.AddHostKey(signer)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(conn, config)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return h
}

func (h *fakeHost) hostKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(h.signer.PublicKey())))
}

func (h *fakeHost) port() int {
	_, p, _ := net.SplitHostPort(h.addr)
	n, _ := strconv.Atoi(p)
	return n
}

// snapshot returns a copy of the counters under the lock.
func (h *fakeHost) snapshot() fakeHost {
	h.mu.Lock()
	defer h.mu.Unlock()
	return fakeHost{
		logins: h.logins, conns: h.conns, live: h.live,
		execs:     slices.Clone(h.execs),
		agentCmds: slices.Clone(h.agentCmds),
		configs:   slices.Clone(h.configs),
		sameHosts: slices.Clone(h.sameHosts),
		shellCmds: slices.Clone(h.shellCmds),
		shells:    h.shells,
		directs:   slices.Clone(h.directs),
		removed:   slices.Clone(h.removed),
		uploads:   h.uploadsCopy(),
	}
}

func (h *fakeHost) uploadsCopy() map[string][]byte {
	out := map[string][]byte{}
	for k, v := range h.uploads {
		out[k] = slices.Clone(v)
	}
	return out
}

func (h *fakeHost) serve(conn net.Conn, config *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	h.mu.Lock()
	h.conns++
	h.live++
	h.mu.Unlock()
	go func() {
		_ = sc.Wait()
		h.mu.Lock()
		h.live--
		h.mu.Unlock()
	}()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			go h.session(sc, nc)
		case "direct-tcpip":
			go h.direct(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

// direct passes a direct-tcpip channel on to the address it names, as a
// jump host does.
func (h *fakeHost) direct(nc ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
	h.mu.Lock()
	h.directs = append(h.directs, addr)
	if a := h.getent[p.Host]; len(a) > 0 {
		addr = net.JoinHostPort(a[0], strconv.Itoa(int(p.Port)))
	}
	h.mu.Unlock()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "unreachable")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		_, _ = io.Copy(ch, conn)
		_ = ch.Close()
	}()
	_, _ = io.Copy(conn, ch)
	_ = conn.Close()
}

func exitWith(ch ssh.Channel, status uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
	_ = ch.Close()
}

func (h *fakeHost) session(sc *ssh.ServerConn, nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	for req := range reqs {
		switch req.Type {
		case "pty-req", "env":
			_ = req.Reply(true, nil)
		case "shell":
			if h.kind == fakeLinux && !h.linuxShell {
				_ = req.Reply(false, nil)
				continue
			}
			h.mu.Lock()
			h.shells++
			h.mu.Unlock()
			_ = req.Reply(true, nil)
			go h.device(ch)
		case "exec":
			var p struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &p)
			h.mu.Lock()
			h.execs = append(h.execs, p.Command)
			drop := p.Command == "uname -sm" && h.dropUname > 0
			if drop {
				h.dropUname--
			}
			h.mu.Unlock()
			if drop {
				_ = sc.Close()
				return
			}
			if h.kind != fakeLinux && h.refuseExec {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			if h.kind == fakeLinux {
				go h.exec(ch, p.Command)
			} else {
				// A device that takes no exec answers with an error
				// and ends the whole connection once it is done.
				go func() {
					_, _ = io.WriteString(ch, "% Invalid input detected at '^' marker.\r\n")
					exitWith(ch, 1)
					_ = sc.Close()
				}()
			}
		default:
			_ = req.Reply(false, nil)
		}
	}
}

const fakeProcARP = `IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:00:00:00:01     *        eth0
192.0.2.30       0x1         0x0         00:00:00:00:00:00     *        eth0
198.51.100.7     0x1         0x2         02:00:00:00:01:07     *        eth1
`

const fakeIPNeigh = `2001:db8::1 dev eth0 lladdr 02:00:00:00:00:01 router REACHABLE
2001:db8::9 dev eth0 FAILED
fe80::ff:fe00:1 dev eth0 lladdr 02:00:00:00:00:01 STALE
`

func (h *fakeHost) exec(ch ssh.Channel, cmd string) {
	reply := func(out string, status uint32) {
		_, _ = io.WriteString(ch, out)
		exitWith(ch, status)
	}
	switch {
	case cmd == "uname -sm":
		reply(h.noise+"Linux "+h.machine+"\n", 0)
	case strings.HasPrefix(cmd, "getent ahosts "):
		if h.noGetent {
			_, _ = io.WriteString(ch.Stderr(), "getent: not found\n")
			exitWith(ch, 127)
			return
		}
		name := strings.Trim(strings.TrimPrefix(cmd, "getent ahosts "), "'")
		addrs, ok := h.getent[name]
		if !ok {
			exitWith(ch, 2)
			return
		}
		var b strings.Builder
		for _, a := range addrs {
			b.WriteString(a + "      STREAM " + name + "\n" + a + "      DGRAM\n")
		}
		reply(b.String(), 0)
	case cmd == "uname -m":
		reply(h.machine+"\n", 0)
	case cmd == "uname -sr":
		reply("Linux 6.1.0-test\n", 0)
	case cmd == "id -u":
		if h.root {
			reply("0\n", 0)
		} else {
			reply("1000\n", 0)
		}
	case cmd == "sudo -n true":
		if h.sudo {
			reply("", 0)
		} else {
			_, _ = io.WriteString(ch.Stderr(), "sudo: a password is required\n")
			exitWith(ch, 1)
		}
	case cmd == "cat /proc/net/arp":
		reply(fakeProcARP, 0)
	case cmd == "ip -6 neigh show":
		reply(fakeIPNeigh, 0)
	case cmd == cleanupCmd:
		reply("", 0)
	case cmd == homeCmd:
		reply(h.home+"\n", 0)
	case strings.HasPrefix(cmd, "rm -f '"):
		h.mu.Lock()
		h.removed = append(h.removed, strings.Trim(strings.TrimPrefix(cmd, "rm -f "), "'"))
		h.mu.Unlock()
		reply("", 0)
	case strings.HasPrefix(cmd, "umask 077; cat > "):
		path := strings.Trim(strings.Fields(cmd)[4], "'")
		data, _ := io.ReadAll(ch)
		h.mu.Lock()
		h.uploads[path] = data
		h.mu.Unlock()
		if !strings.HasSuffix(cmd, "&& chmod 700 '"+path+"'") {
			reply("", 2)
			return
		}
		reply("", 0)
	case strings.Contains(cmd, "/tmp/nf-agent.") || strings.Contains(cmd, h.home+"/.nf-agent."):
		h.mu.Lock()
		h.agentCmds = append(h.agentCmds, cmd)
		h.mu.Unlock()
		sudo := strings.HasPrefix(cmd, "sudo -n ")
		path := strings.Trim(strings.TrimPrefix(cmd, "sudo -n "), "'")
		if strings.HasPrefix(path, "/tmp/") && h.noexecTmp || strings.HasPrefix(path, h.home+"/") && h.noexecHome {
			if sudo {
				_, _ = io.WriteString(ch.Stderr(), "sudo: unable to execute "+path+": Permission denied\n")
				exitWith(ch, 1)
				return
			}
			_, _ = io.WriteString(ch.Stderr(), "sh: "+path+": Permission denied\n")
			exitWith(ch, 126)
			return
		}
		h.agent(ch, sudo || h.root)
	default:
		_, _ = io.WriteString(ch.Stderr(), "unknown command\n")
		exitWith(ch, 127)
	}
}

// aliveEvery is how often the fake nf-agent of an aliveOnly host writes an
// alive event.
const aliveEvery = 20 * time.Millisecond

// agent plays nf-agent: a hello, then two hosts once the first Config came,
// then every further Config recorded until its input ends.
func (h *fakeHost) agent(ch ssh.Channel, root bool) {
	_, _ = io.WriteString(ch.Stderr(), "nf-agent: starting\n")
	_ = agentproto.Write(ch, agentproto.Event{Type: agentproto.TypeHello, Hello: &agentproto.Hello{Version: agentproto.Version, Arch: "amd64", Root: root, SameHost: !h.oldAgent}})
	h.mu.Lock()
	hold := h.neverEnds > 0
	if hold {
		h.neverEnds--
	}
	h.mu.Unlock()
	if hold {
		_ = ch.CloseWrite()
		_, _ = io.Copy(io.Discard, ch)
		return
	}
	sc := agentproto.NewScanner(ch)
	first := true
	ended := make(chan struct{})
	var alive sync.WaitGroup
	for sc.Scan() {
		in, err := agentproto.ParseInput(sc.Bytes())
		if err != nil {
			continue
		}
		if in.Type == agentproto.TypeSameHost {
			h.mu.Lock()
			h.sameHosts = append(h.sameHosts, in.SameHost)
			verdict := h.sameHostVerdict
			h.mu.Unlock()
			_ = agentproto.Write(ch, agentproto.Event{Type: agentproto.TypeSameHost, SameHost: &agentproto.SameHostAnswer{
				ID: in.SameHost.ID, IP: in.SameHost.IP, Verdict: verdict, Note: "eth0: tcp/22: fake check\nsecond line",
			}})
			continue
		}
		cfg := in.Config
		h.mu.Lock()
		h.configs = append(h.configs, cfg)
		h.mu.Unlock()
		if !first {
			continue
		}
		first = false
		if h.aliveOnly {
			_ = agentproto.Write(ch, agentproto.Event{Type: "nf-test-unknown", Message: "from a later version"})
			alive.Add(1)
			go func() {
				defer alive.Done()
				t := time.NewTicker(aliveEvery)
				defer t.Stop()
				for {
					select {
					case <-ended:
						return
					case <-t.C:
						_ = agentproto.Write(ch, agentproto.Event{Type: agentproto.TypeAlive})
					}
				}
			}()
			continue
		}
		_ = agentproto.Write(ch, agentproto.Event{Type: agentproto.TypeHost, Host: &agentproto.Host{IP: "192.0.2.10", MAC: "02:00:00:00:00:0a", Iface: "eth0", Via: agentproto.ViaNeigh, OnLink: true}})
		_ = agentproto.Write(ch, agentproto.Event{Type: agentproto.TypeError, Message: "no root: not listening"})
		_ = agentproto.Write(ch, agentproto.Event{Type: agentproto.TypeHost, Host: &agentproto.Host{IP: "198.51.100.20", MAC: "02:00:00:00:01:14", Iface: "eth0", Via: agentproto.ViaARP, Name: "printer", OnLink: false}})
	}
	close(ended)
	alive.Wait()
	exitWith(ch, 0)
}

const fakeShowVersion = `Cisco IOS XE Software, Version 17.06.04
Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.6.4, RELEASE SOFTWARE (fc1)`

const fakeShowIPARP = `Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.1               -   0200.0000.0001  ARPA   Vlan10
Internet  192.0.2.20              0   Incomplete      ARPA
Internet  198.51.100.7            3   0200.0000.0107  ARPA   GigabitEthernet1/0/24`

const fakeShowIPv6 = `IPv6 Address                              Age Link-layer Addr State Interface
2001:DB8::A                                 1 0200.0000.000a  STALE Vl10`

// device plays the shell of a network device: a Cisco IOS switch, or one of
// a kind nobody knows.
func (h *fakeHost) device(ch ssh.Channel) {
	prompt, banner := "sw1#", "\r\nUser Access Verification\r\n\r\n"
	replies := map[string]string{
		"terminal length 0":   "",
		"show version":        fakeShowVersion,
		"show ip arp":         fakeShowIPARP,
		"show ipv6 neighbors": fakeShowIPv6,
	}
	switch h.kind {
	case fakeUnknown:
		prompt, banner = "box>", "Welcome to ExampleOS 1.0\r\nAuthorised use only\r\n"
		replies = map[string]string{}
	case fakeLinux:
		prompt, banner = "ops@lin:~$ ", "Linux lin 6.1.0 x86_64\r\n\r\nLast login: never\r\n"
		replies = map[string]string{}
	}
	if _, err := io.WriteString(ch, banner+prompt); err != nil {
		return
	}
	in := bufio.NewReader(ch)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			_ = ch.Close()
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		h.mu.Lock()
		h.shellCmds = append(h.shellCmds, cmd)
		h.mu.Unlock()
		out, ok := replies[cmd]
		switch {
		case ok:
		case h.kind == fakeLinux:
			out = "-bash: " + strings.Fields(cmd + " x")[0] + ": command not found"
		default:
			out = "% Unknown command"
		}
		var b strings.Builder
		b.WriteString(cmd + "\r\n")
		if out != "" {
			b.WriteString(strings.ReplaceAll(out, "\n", "\r\n") + "\r\n")
		}
		b.WriteString(prompt)
		if _, err := io.WriteString(ch, b.String()); err != nil {
			return
		}
	}
}

// fakeSink records what the Manager hands on.
type fakeSink struct {
	mu     sync.Mutex
	obs    map[string][]models.SSHObservation // the last batch of each target
	all    map[string][]models.SSHObservation // every batch of each target
	forgot []string
	// sameHost holds every same-host answer: target, IP, verdict, note.
	sameHost [][4]string
}

func newFakeSink() *fakeSink {
	return &fakeSink{obs: map[string][]models.SSHObservation{}, all: map[string][]models.SSHObservation{}}
}

func (s *fakeSink) ObserveSSH(target string, obs []models.SSHObservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs[target] = slices.Clone(obs)
	s.all[target] = append(s.all[target], obs...)
}

func (s *fakeSink) ForgetSSH(target string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgot = append(s.forgot, target)
	delete(s.obs, target)
	delete(s.all, target)
}

func (s *fakeSink) SameHostResult(target, ip, verdict, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sameHost = append(s.sameHost, [4]string{target, ip, verdict, note})
}

func (s *fakeSink) sameHostResults() [][4]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sameHost)
}

func (s *fakeSink) seen(target string) []models.SSHObservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.all[target])
}

func (s *fakeSink) forgotten() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.forgot)
}

var fastTiming = timing{
	poll:            20 * time.Millisecond,
	resolve:         time.Second,
	dial:            5 * time.Second,
	command:         5 * time.Second,
	upload:          5 * time.Second,
	retryMin:        50 * time.Millisecond,
	retryMax:        200 * time.Millisecond,
	authRetryMin:    100 * time.Millisecond,
	authRetryMax:    200 * time.Millisecond,
	hostKeyRecheck:  50 * time.Millisecond,
	excludedRecheck: 50 * time.Millisecond,
	neighbours:      100 * time.Millisecond,
	device:          100 * time.Millisecond,
	unsupported:     time.Hour,
	batch:           20 * time.Millisecond,
	batchMax:        100,
	test:            10 * time.Second,
	hostWindow:      30 * time.Minute,
	silent:          time.Minute,
}

// rig is a Manager on a database of its own, with the switches a test turns.
type rig struct {
	t       *testing.T
	st      *sshtarget.Store
	sink    *fakeSink
	m       *Manager
	active  atomic.Bool
	exclude atomic.Pointer[[]string]
}

func newRig(t *testing.T) *rig {
	t.Helper()
	d, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st, err := sshtarget.New(d)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, st: st, sink: newFakeSink()}
	r.active.Store(true)
	r.setExclude(nil)
	r.m = New(st, r.sink, Options{
		ARPRate: 7,
		Exclude: func() []string { return *r.exclude.Load() },
		Active:  r.active.Load,
	})
	r.m.timing = fastTiming
	r.m.agentFor = func(machine string) ([]byte, string, bool) {
		if machine == "x86_64" {
			return []byte(fakeAgent), "amd64", true
		}
		return nil, "", false
	}
	return r
}

func (r *rig) setExclude(lines []string) { r.exclude.Store(&lines) }

// run starts the Manager until the test ends.
func (r *rig) run() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.m.Run(ctx)
		close(done)
	}()
	r.t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			r.t.Error("the Manager did not stop")
		}
	})
}

// add stores a target for h, with its host key approved when approve.
func (r *rig) add(name string, h *fakeHost, kind string, approve bool) uint {
	r.t.Helper()
	tg, err := r.st.Create(sshtarget.Input{Name: name, Address: "127.0.0.1", Port: h.port(), User: "ops",
		Password: testPassword, Kind: kind, Enabled: true})
	if err != nil {
		r.t.Fatal(err)
	}
	if approve {
		r.approve(tg.ID, h)
	}
	return tg.ID
}

func (r *rig) approve(id uint, h *fakeHost) {
	r.t.Helper()
	if err := r.st.SetPendingHostKey(id, h.hostKey()); err != nil {
		r.t.Fatal(err)
	}
	if err := r.st.ApproveHostKey(id, ssh.FingerprintSHA256(h.signer.PublicKey())); err != nil {
		r.t.Fatal(err)
	}
}

// waitState waits for the target id to be in state and returns its status.
func (r *rig) waitState(id uint, state string) Status {
	r.t.Helper()
	var st Status
	eventually(r.t, "target "+strconv.Itoa(int(id))+" "+state, func() bool {
		st, _ = r.m.Status(id)
		return st.State == state
	}, func() string { return st.State + ": " + st.Message })
	return st
}

func eventually(t *testing.T, what string, cond func() bool, last func() string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			msg := ""
			if last != nil {
				msg = " (last: " + last() + ")"
			}
			t.Fatalf("timed out waiting for %s%s", what, msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
