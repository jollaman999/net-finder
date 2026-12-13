// The fake devices here imitate prompts, pagers, echo and escape sequences
// after public documentation and common examples. They have not been
// compared with real devices; see samples_test.go.

package netdev

import (
	"bufio"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const testTimeout = 2 * time.Second

// fakeDevice plays a device CLI on the far side of a pair of pipes.
type fakeDevice struct {
	banner     string              // written first, "\n" sent as "\r\n"
	anyKey     bool                // then "Press any key to continue" and wait for a key
	waitEnter  bool                // print the first prompt only after a newline
	prompt     string              // written as is, may carry escape sequences
	preamble   string              // written as is before every prompt
	echo       func(string) string // how a command is echoed, nil for plain
	pageLines  int                 // lines per screen while paging is on, 0 for never
	pager      string              // pager text
	wipe       string              // written after the pager is answered
	noPage     string              // command that turns paging off
	keepPaging bool                // ignore noPage
	replies    map[string]string   // command -> output
	unknown    string              // output for any other command

	mu   sync.Mutex
	got  []string
	errs []string
}

func (d *fakeDevice) fail(format string) {
	d.mu.Lock()
	d.errs = append(d.errs, format)
	d.mu.Unlock()
}

func (d *fakeDevice) serve(in *bufio.Reader, out io.Writer) {
	wr := func(s string) bool {
		_, err := io.WriteString(out, s)
		return err == nil
	}
	if !wr(strings.ReplaceAll(d.banner, "\n", "\r\n")) {
		return
	}
	if d.anyKey {
		if !wr("Press any key to continue") {
			return
		}
		if b, err := in.ReadByte(); err != nil || b != ' ' {
			d.fail("login key was not a space")
			return
		}
		wr("\r\n")
	}
	if d.waitEnter {
		if _, err := in.ReadString('\n'); err != nil {
			return
		}
	}
	if !wr(d.preamble + d.prompt) {
		return
	}
	paging := d.pageLines > 0
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		d.mu.Lock()
		d.got = append(d.got, cmd)
		d.mu.Unlock()
		echo := cmd
		if d.echo != nil {
			echo = d.echo(cmd)
		}
		wr(echo + "\r\n")
		reply, ok := d.replies[cmd]
		if !ok {
			reply = d.unknown
		}
		if cmd == d.noPage && !d.keepPaging {
			paging = false
		}
		var lines []string
		if reply != "" {
			lines = strings.Split(reply, "\n")
		}
		for i, l := range lines {
			if paging && i > 0 && i%d.pageLines == 0 {
				wr(d.pager)
				if b, err := in.ReadByte(); err != nil || b != ' ' {
					d.fail("pager answer was not a space")
					return
				}
				wr(d.wipe)
			}
			if !wr(l + "\r\n") {
				return
			}
		}
		if !wr(d.preamble + d.prompt) {
			return
		}
	}
}

func (d *fakeDevice) commands() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.got...)
}

// connect starts d and returns the session side of its pipes.
func connect(t *testing.T, d *fakeDevice) io.ReadWriter {
	t.Helper()
	outR, outW := io.Pipe() // device -> session
	inR, inW := io.Pipe()   // session -> device
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.serve(bufio.NewReader(inR), outW)
		outW.Close()
	}()
	t.Cleanup(func() {
		inW.Close()
		outR.Close()
		<-done
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, e := range d.errs {
			t.Error("device:", e)
		}
	})
	return struct {
		io.Reader
		io.Writer
	}{outR, inW}
}

func ciscoDevice() *fakeDevice {
	return &fakeDevice{
		banner:    "\n\nAuthorized access only\n\n",
		prompt:    "sw1#",
		pageLines: 8,
		pager:     " --More-- ",
		wipe:      strings.Repeat("\b", 10) + strings.Repeat(" ", 10) + strings.Repeat("\b", 10),
		noPage:    "terminal length 0",
		replies: map[string]string{
			"show version":        ciscoShowVersion,
			"terminal length 0":   "",
			"show ip arp":         ciscoShowIPARP,
			"show ipv6 neighbors": ciscoShowIPv6Neighbors,
		},
		unknown: "                   ^\n% Invalid input detected at '^' marker.\n",
	}
}

// Each kind of device goes through NewSession, Detect and two Collect calls;
// the setup commands are sent once.
func TestDeviceFlow(t *testing.T) {
	cases := []struct {
		name     string
		dev      *fakeDevice
		prompt   string
		vendor   Vendor
		version  string
		want     []Neighbor
		commands []string
	}{
		{
			name:    "cisco",
			dev:     ciscoDevice(),
			prompt:  "sw1#",
			vendor:  CiscoIOS,
			version: "Cisco IOS XE Software, Version 17.03.04a",
			want: []Neighbor{
				n("192.0.2.1", "02:00:00:00:00:01", "Vlan10"),
				n("192.0.2.10", "02:00:00:00:00:0a", "Vlan10"),
				n("198.51.100.7", "02:00:00:00:01:07", "GigabitEthernet1/0/24"),
				n("2001:db8::1", "02:00:00:00:00:01", "Vl10"),
				n("2001:db8::a", "02:00:00:00:00:0a", "Vl10"),
			},
			commands: []string{"show version", "terminal length 0",
				"show ip arp", "show ipv6 neighbors", "show ip arp", "show ipv6 neighbors"},
		},
		{
			name: "junos",
			dev: &fakeDevice{
				banner:    "--- JUNOS 21.4R3.15 Kernel 64-bit\n",
				prompt:    "user@r1> ",
				preamble:  "\r\n{master:0}\r\n",
				pageLines: 4,
				pager:     "---(more)---",
				wipe:      "\r" + strings.Repeat(" ", 40) + "\r",
				noPage:    "set cli screen-length 0",
				replies: map[string]string{
					"show version":            junosShowVersion,
					"set cli screen-length 0": "Screen length set to 0",
					"show arp no-resolve":     junosShowARP,
					"show ipv6 neighbors":     junosShowIPv6Neighbors,
				},
				unknown: "                ^\nunknown command.",
			},
			prompt:  "user@r1>",
			vendor:  Junos,
			version: "Junos: 21.4R3.15",
			want: []Neighbor{
				n("192.0.2.1", "02:00:00:00:00:01", "ge-0/0/0.0"),
				n("192.0.2.2", "02:00:00:00:00:02", "irb.10"),
				n("2001:db8::1", "02:00:00:00:00:01", "ge-0/0/0.0"),
				n("2001:db8:1234:5678:9abc:def0:1234:5678", "02:00:00:00:00:05", "irb.10"),
			},
			commands: []string{"show version", "set cli screen-length 0",
				"show arp no-resolve", "show ipv6 neighbors", "show arp no-resolve", "show ipv6 neighbors"},
		},
		{
			name: "vrp",
			dev: &fakeDevice{
				banner: "Info: The max number of VTY users is 10, and the number\n" +
					"      of current VTY users on line is 1.\n",
				prompt:     "<HUAWEI>",
				pageLines:  5,
				pager:      "  ---- More ----",
				wipe:       "\x1b[42D" + strings.Repeat(" ", 42) + "\x1b[42D",
				noPage:     "screen-length 0 temporary",
				keepPaging: true, // the tables still page, to exercise the pager
				replies: map[string]string{
					"display version":           vrpDisplayVersion,
					"screen-length 0 temporary": "Info: The configuration takes effect on the current user terminal interface only.",
					"display arp":               vrpDisplayARP,
					"display ipv6 neighbors":    vrpDisplayIPv6Neighbors,
				},
				unknown: "Error: Unrecognized command found at '^' position.",
			},
			prompt:  "<HUAWEI>",
			vendor:  VRP,
			version: "VRP (R) software, Version 8.180 (CE6850EI V200R005C10SPC800)",
			want: []Neighbor{
				n("192.0.2.1", "02:00:00:00:00:01", "Vlanif10"),
				n("192.0.2.2", "02:00:00:00:00:02", "GE0/0/1"),
				n("192.0.2.3", "02:00:00:00:00:03", "GE0/0/2"),
				n("2001:db8::2", "02:00:00:00:00:02", "Vlanif10"),
			},
			commands: []string{"display version", "screen-length 0 temporary",
				"display arp", "display ipv6 neighbors", "display arp", "display ipv6 neighbors"},
		},
		{
			name: "comware",
			dev: &fakeDevice{
				banner: strings.Repeat("*", 78) + "\n" +
					"* Copyright (c) 2004-2021 New H3C Technologies Co., Ltd. All rights reserved.*\n" +
					"* Without the owner's prior written consent,                                 *\n" +
					"* no decompiling or reverse-engineering shall be allowed.                    *\n" +
					strings.Repeat("*", 78) + "\n\n",
				prompt:    "<H3C>",
				pageLines: 2,
				pager:     "---- More ----",
				wipe:      "\x1b[16D                \x1b[16D",
				noPage:    "screen-length disable",
				replies: map[string]string{
					"display version":            comwareDisplayVersion,
					"screen-length disable":      "",
					"display arp":                comwareDisplayARP,
					"display ipv6 neighbors all": comwareDisplayIPv6Neighbors,
				},
				unknown: "                  ^\n % Unrecognized command found at '^' position.",
			},
			prompt:  "<H3C>",
			vendor:  Comware,
			version: "H3C Comware Software, Version 7.1.070, Release 6635P07",
			want: []Neighbor{
				n("192.0.2.1", "02:00:00:00:00:01", "GE1/0/1"),
				n("192.0.2.2", "02:00:00:00:00:02", "Vlan10"),
				n("2001:db8::1", "02:00:00:00:00:01", "GE1/0/1"),
			},
			commands: []string{"display version", "screen-length disable",
				"display arp", "display ipv6 neighbors all", "display arp", "display ipv6 neighbors all"},
		},
		{
			name: "aruba",
			dev: &fakeDevice{
				banner:    arubaBanner,
				anyKey:    true,
				prompt:    "\x1b[1;24r\x1b[24;1H\x1b[2K\x1b[24;1H\x1b[?25h\x1b[24;1HHP-2920# ",
				echo:      func(c string) string { return "\x1b[24;10H" + c + "\x1b[K" },
				pageLines: 3,
				pager:     "-- MORE --, next page: Space, next line: Enter, quit: Control-C",
				wipe:      "\x1b[2K\r",
				noPage:    "no page",
				replies: map[string]string{
					"show version": arubaShowVersion,
					"no page":      "",
					"show arp":     arubaShowARP,
				},
				unknown: "Invalid input: display",
			},
			prompt:  "HP-2920#",
			vendor:  ArubaOS,
			version: "WB.16.10.0009",
			want: []Neighbor{
				n("192.0.2.1", "02:00:00:00:00:01", "1"),
				n("192.0.2.2", "02:00:00:00:00:02", "24"),
				n("192.0.2.3", "02:00:00:00:00:03", "Trk1"),
			},
			commands: []string{"show version", "no page", "show arp", "show arp"},
		},
		{
			name: "routeros",
			dev: &fakeDevice{
				banner:    "\n\n  MikroTik RouterOS 7.11.2 (c) 1999-2023       https://www.mikrotik.com/\n\n",
				waitEnter: true,
				prompt:    "\x1b[9999B[admin@MikroTik] > ",
				echo: func(c string) string {
					return "\r\x1b[K[admin@MikroTik] > \x1b[m\x1b[35m" + c + "\x1b[m"
				},
				replies: map[string]string{
					"/system resource print":                    routerOSResource,
					"/ip arp print terse without-paging":        routerOSARP,
					"/ipv6 neighbor print terse without-paging": routerOSIPv6Neighbors,
				},
				unknown: "bad command name",
			},
			prompt:  "[admin@MikroTik] >",
			vendor:  RouterOS,
			version: "version: 7.11.2 (stable)",
			want: []Neighbor{
				n("192.0.2.1", "02:00:00:00:00:01", "bridge"),
				n("192.0.2.10", "02:00:00:00:00:0a", "ether2"),
				n("192.0.2.40", "02:00:00:00:00:28", "bridge"),
				n("2001:db8::1", "02:00:00:00:00:01", "bridge"),
			},
			commands: []string{"/system resource print",
				"/ip arp print terse without-paging", "/ipv6 neighbor print terse without-paging",
				"/ip arp print terse without-paging", "/ipv6 neighbor print terse without-paging"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, err := NewSession(connect(t, c.dev), testTimeout)
			if err != nil {
				t.Fatal(err)
			}
			if s.Prompt() != c.prompt {
				t.Errorf("prompt = %q, want %q", s.Prompt(), c.prompt)
			}
			v, ver, err := Detect(s)
			if err != nil {
				t.Fatal(err)
			}
			if v != c.vendor || ver != c.version {
				t.Errorf("Detect = %q, %q; want %q, %q", v, ver, c.vendor, c.version)
			}
			for i := range 2 {
				got, err := Collect(s, v)
				if err != nil {
					t.Fatalf("Collect #%d: %v", i+1, err)
				}
				if !reflect.DeepEqual(got, c.want) {
					t.Errorf("Collect #%d\n got  %v\n want %v", i+1, got, c.want)
				}
			}
			if got := c.dev.commands(); !reflect.DeepEqual(got, c.commands) {
				t.Errorf("commands sent\n got  %q\n want %q", got, c.commands)
			}
		})
	}
}

// A device none of the probes recognise is Unknown with its banner's first
// line, and Collect refuses it without sending anything.
func TestDeviceFlowUnknown(t *testing.T) {
	d := &fakeDevice{
		banner:  "\nWelcome to ExampleOS 1.2\nUnauthorized use prohibited\n",
		prompt:  "box> ",
		unknown: "% Unknown command",
	}
	s, err := NewSession(connect(t, d), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	v, ver, err := Detect(s)
	if err != nil {
		t.Fatal(err)
	}
	if v != Unknown || ver != "Welcome to ExampleOS 1.2" {
		t.Errorf("Detect = %q, %q; want unknown and the banner line", v, ver)
	}
	if _, err := Collect(s, v); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Collect error = %v, want ErrUnsupported", err)
	}
	want := []string{"show version", "display version"}
	if got := d.commands(); !reflect.DeepEqual(got, want) {
		t.Errorf("commands sent = %q, want %q", got, want)
	}
}

// Run strips the echo and prompt and keeps the command's own lines as sent.
func TestRunOutput(t *testing.T) {
	d := ciscoDevice()
	d.replies["show clock"] = "*10:00:00.000 UTC Wed Dec 9 2026"
	s, err := NewSession(connect(t, d), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Run("show clock")
	if err != nil {
		t.Fatal(err)
	}
	if out != "*10:00:00.000 UTC Wed Dec 9 2026" {
		t.Errorf("Run = %q", out)
	}
	if b := s.Banner(); b != "Authorized access only" {
		t.Errorf("Banner = %q", b)
	}
	// Paging is still on here, so the table comes in two screens.
	out, err = s.Run("show version")
	if err != nil {
		t.Fatal(err)
	}
	if out != ciscoShowVersion {
		t.Errorf("paged output differs\n got  %q\n want %q", out, ciscoShowVersion)
	}
}

// A device that stops answering makes Run fail after the timeout instead of
// waiting for ever.
func TestRunTimeout(t *testing.T) {
	outR, outW := io.Pipe()
	inR, inW := io.Pipe()
	go func() {
		io.WriteString(outW, "r1#")
		io.Copy(io.Discard, inR) // read commands, never answer
	}()
	t.Cleanup(func() { inW.Close(); outR.Close(); outW.Close(); inR.Close() })
	s, err := NewSession(struct {
		io.Reader
		io.Writer
	}{outR, inW}, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = s.Run("show ip arp")
	if err == nil || !strings.Contains(err.Error(), "no prompt within") {
		t.Fatalf("Run error = %v, want a timeout", err)
	}
	if d := time.Since(start); d < 300*time.Millisecond || d > 3*time.Second {
		t.Errorf("Run gave up after %s, want about 300ms", d)
	}
}

// A connection that closes before any prompt is an error, not a hang.
func TestNewSessionClosed(t *testing.T) {
	outR, outW := io.Pipe()
	inR, inW := io.Pipe()
	go func() {
		io.WriteString(outW, "Connection refused by policy\r\n")
		outW.Close()
	}()
	t.Cleanup(func() { inW.Close(); inR.Close(); outR.Close() })
	_, err := NewSession(struct {
		io.Reader
		io.Writer
	}{outR, inW}, testTimeout)
	if err == nil || !strings.Contains(err.Error(), "closed before a prompt") {
		t.Fatalf("NewSession error = %v, want closed before a prompt", err)
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"a\r\nb": "a\nb",
		" --More-- \b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b192.0.2.1":      "192.0.2.1",
		"  ---- More ----\x1b[42D" + strings.Repeat(" ", 42) + "\x1b[42D192.0.2.1 x": "192.0.2.1 x",
		"\x1b[1;32mgreen\x1b[0m text": "green text",
		"\x1b]0;title\x07prompt#":     "prompt#",
		"abcdef\x1b[3D\x1b[K":         "abc",
		"\x1b[24;1Hsw#":               "sw#",
		"keep\x1b[2Kgone":             "    gone",
		"bell\x07 and nul\x00":        "bell and nul",
		// Lines with characters other than ASCII, and ASCII lines that
		// get one part way through.
		"€abc\rX":                   "Xabc",
		"abc\r€":                    "€bc",
		"ab\x1b[1D€d":               "a€d",
		"x\x1b[3C€  \t\na  \x1b[1D": "x   €\na",
		"€€€\x1b[2D\x1b[K":          "€",
		"€€€\x1b[2D\x1b[1K":         " €€",
		"€€€\x1b[2D\x1b[2Kz":        " z",
		"a\xffb\n\xc3":              "a\ufffdb\n\ufffd",
		"€\nabc\x1b[1D\x1b[1K":      "€\n  c",
	} {
		if got, err := clean(in); err != nil || got != want {
			t.Errorf("clean(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestLooksLikePrompt(t *testing.T) {
	for line, want := range map[string]bool{
		"Router#":            true,
		"user@r1>":           true,
		"<HUAWEI>":           true,
		"[admin@MikroTik] >": true,
		"user@host:~$":       true,
		"#####":              false,
		"--More--":           false,
		"Password:":          false,
		"":                   false,
	} {
		if got := looksLikePrompt(line); got != want {
			t.Errorf("looksLikePrompt(%q) = %v, want %v", line, got, want)
		}
	}
}

// The "{master:0}" line Junos prints above its prompt is not output.
func TestRunDropsJunosBraceLine(t *testing.T) {
	d := &fakeDevice{
		prompt:   "user@r1> ",
		preamble: "\r\n{master:0}\r\n",
		replies:  map[string]string{"show system uptime": "Current time: 2026-12-09 10:00:00 UTC"},
	}
	s, err := NewSession(connect(t, d), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Run("show system uptime")
	if err != nil {
		t.Fatal(err)
	}
	if out != "Current time: 2026-12-09 10:00:00 UTC" {
		t.Errorf("Run = %q", out)
	}
}
