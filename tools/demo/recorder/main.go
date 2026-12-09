// Command recorder drives the net-finder web UI in a headless Chrome and saves
// a screenshot after every step. The frames and a list of how long each one is
// held are what run.sh turns into docs/demo.gif.
//
// The recording is a list of named scenes; -scenes picks the ones that are
// recorded. The sign-in and the scan always run, off camera when they are not
// picked, because every scene after them needs what they leave behind.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/chromedp"
)

type config struct {
	base            string
	passwordFile    string
	frames          string
	downloads       string
	chrome          string
	account         string
	accountPassword string
	afterScan       string
	change          string
	changeIP        string
	exclude         string
	sshName         string
	sshAddress      string
	sshUser         string
	sshPassword     string
	sshExpect       string
	services        int
	hostnames       int
	width           int
	height          int
	pace            float64
}

// scene is one part of the recording. A scene that is needed runs even when it
// is not picked, without taking frames.
type scene struct {
	name   string
	needed bool
	run    func(*recorder, config) error
}

var scenes = []scene{
	{"login", true, sceneLogin},
	{"scan", true, sceneScan},
	{"conflicts", false, sceneConflicts},
	{"security", false, sceneSecurity},
	{"protocols", false, sceneProtocols},
	{"ipv6", false, sceneIPv6},
	{"compare", false, sceneCompare},
	{"settings-general", false, sceneSettingsGeneral},
	{"settings-logs", false, sceneSettingsLogs},
	{"settings-ssh", false, sceneSettingsSSH},
	{"settings-https", false, sceneSettingsHTTPS},
	{"settings-users", false, sceneSettingsUsers},
	{"settings-backup", false, sceneSettingsBackup},
	{"settings-update", false, sceneSettingsUpdate},
	{"dark", false, sceneDark},
}

const defaultScenes = "scan,conflicts,security,protocols,ipv6,compare,settings-general,settings-logs,settings-ssh," +
	"settings-https,settings-users,settings-backup,settings-update,dark"

// The user the users scene adds and the password the backup scene seals the
// settings file with. Both belong to the demo installation, which exists only
// while run.sh runs.
const (
	demoUser         = "noc-operator"
	demoUserPassword = "demo-operator-pass" // hook:allow (demo user of a throwaway container)
	demoFilePassword = "demo-backup-pass"   // hook:allow (demo settings file of a throwaway container)
)

func sceneNames() []string {
	names := make([]string, len(scenes))
	for i, s := range scenes {
		names[i] = s.name
	}

	return names
}

func main() {
	var cfg config

	flag.StringVar(&cfg.base, "base", "https://192.0.2.10:9090", "address net-finder serves the UI on")
	flag.StringVar(&cfg.passwordFile, "initial-password-file", "", "a copy of the initial-password file of the demo installation")
	flag.StringVar(&cfg.frames, "frames", "frames", "directory the frames and frames.txt are written to")
	flag.StringVar(&cfg.downloads, "downloads", "downloads", "directory Chrome saves the exported files in")
	flag.StringVar(&cfg.chrome, "chrome", "/usr/bin/google-chrome", "Chrome executable")
	flag.StringVar(&cfg.account, "account", "admin", "username the setup gives the account")
	flag.StringVar(&cfg.accountPassword, "account-password", "demo-account-pass", "password the setup gives the account") // hook:allow (demo account of a throwaway container)
	flag.StringVar(&cfg.afterScan, "after-scan", "", "shell command run once the scan is done (the ARP spoofing starts here)")
	flag.StringVar(&cfg.change, "change", "", "shell command that changes the demo network between the export and the compare")
	flag.StringVar(&cfg.changeIP, "change-ip", "", "address of the host the -change command brings in")
	flag.StringVar(&cfg.exclude, "exclude", "", "line the general settings scene adds to the scan exclusion list")
	flag.StringVar(&cfg.sshName, "ssh-name", "remote-gw", "name the SSH scene gives the target it adds")
	flag.StringVar(&cfg.sshAddress, "ssh-address", "", "address of the SSH target the SSH scene adds")
	flag.StringVar(&cfg.sshUser, "ssh-user", "", "account on the SSH target")
	flag.StringVar(&cfg.sshPassword, "ssh-password", "", "password of the account on the SSH target")
	flag.StringVar(&cfg.sshExpect, "ssh-expect", "", "comma-separated addresses the SSH target sees and this machine does not, which the SSH scene waits for")
	// Six and not seven: the pi's web page also shows on the conflicted
	// address .45 only when the SYN to .45 reaches the pi rather than the
	// phone, which is the ARP race the conflict is there to show.
	flag.IntVar(&cfg.services, "services", 6, "hosts with a service the host list waits for before it moves on")
	flag.IntVar(&cfg.hostnames, "hostnames", 6, "hosts with a hostname the host list waits for before it moves on")
	flag.IntVar(&cfg.width, "width", 1280, "viewport width")
	flag.IntVar(&cfg.height, "height", 800, "viewport height")
	flag.Float64Var(&cfg.pace, "pace", 1.5, "how many times as long every frame is held as the recording asks for")
	picked := flag.String("scenes", defaultScenes, "comma-separated scenes to record, in the order of -list, or all")
	list := flag.Bool("list", false, "print the scenes and exit")
	flag.Parse()

	if *list {
		fmt.Println(strings.Join(sceneNames(), "\n"))

		return
	}

	if cfg.passwordFile == "" {
		log.Fatal("-initial-password-file is required")
	}

	if cfg.pace <= 0 {
		log.Fatal("-pace must be more than 0")
	}

	chosen, err := pickScenes(*picked)
	if err != nil {
		log.Fatal(err)
	}

	if err := record(cfg, chosen); err != nil {
		log.Fatal(err)
	}
}

// pickScenes reads -scenes: the names of the scenes to record, or all.
func pickScenes(arg string) (map[string]bool, error) {
	chosen := map[string]bool{}
	names := sceneNames()

	if strings.TrimSpace(arg) == "all" {
		for _, name := range names {
			chosen[name] = true
		}

		return chosen, nil
	}

	for _, name := range strings.Split(arg, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		if !slices.Contains(names, name) {
			return nil, fmt.Errorf("-scenes: there is no scene %q (the scenes are %s)", name, strings.Join(names, ", "))
		}

		chosen[name] = true
	}

	if len(chosen) == 0 {
		return nil, errors.New("-scenes names no scene")
	}

	return chosen, nil
}

func record(cfg config, chosen map[string]bool) error {
	initial, err := os.ReadFile(cfg.passwordFile)
	if err != nil {
		return fmt.Errorf("reading the initial password: %w", err)
	}

	for _, dir := range []string{cfg.frames, cfg.downloads} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	downloads, err := filepath.Abs(cfg.downloads)
	if err != nil {
		return err
	}

	options := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	options = append(options,
		chromedp.ExecPath(cfg.chrome),
		chromedp.WindowSize(cfg.width, cfg.height),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("lang", "en-US"),
		chromedp.Env("LANG=en_US.UTF-8", "LC_ALL=en_US.UTF-8"),
	)

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), options...)
	defer cancelAlloc()

	ctx, cancelCtx := chromedp.NewContext(allocCtx)
	defer cancelCtx()

	ctx, cancelTimeout := context.WithTimeout(ctx, 20*time.Minute)
	defer cancelTimeout()

	r := &recorder{ctx: ctx, dir: cfg.frames, downloads: downloads, pace: cfg.pace,
		initial: strings.TrimSpace(string(initial))}

	if err := chromedp.Do(ctx, chromedp.EmulateViewport(int64(cfg.width), int64(cfg.height))); err != nil {
		return fmt.Errorf("starting Chrome: %w", err)
	}

	if _, err := chromedp.CallBrowser(ctx, browser.SetDownloadBehavior, browser.SetDownloadBehaviorParams{
		Behavior:     browser.SetDownloadBehaviorBehaviorAllow,
		DownloadPath: downloads,
	}); err != nil {
		return fmt.Errorf("letting Chrome save downloads: %w", err)
	}

	for _, s := range scenes {
		if !chosen[s.name] && !s.needed {
			continue
		}

		r.off = !chosen[s.name]
		log.Printf("scene %s%s", s.name, map[bool]string{true: " (off camera)"}[r.off])

		if err := s.run(r, cfg); err != nil {
			r.off = false
			_ = r.shot(time.Second)
			_ = r.writeList()

			return fmt.Errorf("scene %q: %w", s.name, err)
		}
	}

	r.off = false
	r.hold(1500 * time.Millisecond)

	return r.writeList()
}

// sceneLogin signs in with the initial password, leaving the username empty,
// and sets up the account the form asks for next.
func sceneLogin(r *recorder, cfg config) error {
	if err := r.navigate(cfg.base + "/"); err != nil {
		return err
	}

	if err := r.run(
		chromedp.Evaluate[chromedp.Void](`localStorage.setItem("lang", "en"); localStorage.setItem("theme", "light")`),
		chromedp.Reload(),
		chromedp.WaitVisible(chromedp.CSS(`#loginPass`)),
	); err != nil {
		return err
	}

	if err := r.caption("Sign in with the initial password and set up the account"); err != nil {
		return err
	}

	r.pause(time.Second)

	if err := r.typeInto(`#loginPass`, r.initial, 8); err != nil {
		return err
	}

	if err := r.click(`#btnLogin`, `#setupUser`); err != nil {
		return err
	}

	if err := r.typeInto(`#setupUser`, cfg.account, 3); err != nil {
		return err
	}

	if err := r.typeInto(`#setupPass`, cfg.accountPassword, 6); err != nil {
		return err
	}

	if err := r.typeInto(`#setupPass2`, cfg.accountPassword, 6); err != nil {
		return err
	}

	if err := r.click(`#btnSetup`, ``); err != nil {
		return err
	}

	if err := r.waitTrue(`loggedIn || document.querySelector("#setupMsg .alert-msg-err") !== null`,
		"the dashboard after the setup", 20*time.Second); err != nil {
		return err
	}

	var in bool

	if err := r.run(into(chromedp.Evaluate[bool](`loggedIn`), &in)); err != nil {
		return err
	}

	// Chrome drops requests that are in flight when the interfaces of this
	// machine change, which the containers starting a moment ago do. When the
	// answer to the setup was lost that way the account is there all the same:
	// sign in with it.
	if !in {
		var msg string

		if err := r.run(into(chromedp.Evaluate[string](`document.getElementById("setupMsg").textContent`), &msg)); err != nil {
			return err
		}

		log.Printf("the setup said %q; signing in with the account", msg)

		if err := r.signIn(cfg); err != nil {
			return err
		}
	}

	return r.caption("")
}

// signIn loads the page again and signs in with the account the setup made.
func (r *recorder) signIn(cfg config) error {
	if err := r.navigate(cfg.base + "/"); err != nil {
		return err
	}

	visible := `document.getElementById("authOverlay").style.display !== "none" && document.getElementById("loginForm").style.display !== "none"`
	if err := r.waitTrue("loggedIn || ("+visible+")", "the login form", 20*time.Second); err != nil {
		return err
	}

	var in bool

	if err := r.run(into(chromedp.Evaluate[bool](`loggedIn`), &in)); err != nil {
		return err
	}

	if in {
		return nil
	}

	if err := r.typeInto(`#loginUser`, cfg.account, 3); err != nil {
		return err
	}

	if err := r.typeInto(`#loginPass`, cfg.accountPassword, 6); err != nil {
		return err
	}

	for try := 1; ; try++ {
		if err := r.click(`#btnLogin`, ``); err != nil {
			return err
		}

		if err := r.waitTrue(`loggedIn || document.querySelector("#loginMsg .alert-msg-err") !== null`,
			"the dashboard after signing in", 20*time.Second); err != nil {
			return err
		}

		if err := r.run(into(chromedp.Evaluate[bool](`loggedIn`), &in)); err != nil {
			return err
		}

		if in {
			return nil
		}

		if try == 3 {
			return errors.New("signing in with the account failed three times")
		}

		time.Sleep(2 * time.Second)
	}
}

const (
	hostsWithService  = `rawHosts.filter(h => (h.note || "") !== "").length`
	hostsWithHostname = `rawHosts.filter(h => (h.hostname || "") !== "").length`
)

// sceneScan starts the scan and keeps taking frames while the progress bar
// runs and the host list fills in, then while the service scan names what
// runs on the hosts and the hostnames come in.
func sceneScan(r *recorder, cfg config) error {
	if err := r.caption("1. Start a scan: the hosts come in with their vendors"); err != nil {
		return err
	}

	r.pause(800 * time.Millisecond)

	if err := r.click(`#btnScan`, ``); err != nil {
		return err
	}

	if err := r.waitTrueWhileShooting(`document.getElementById("statusBadge").classList.contains("status-done")`,
		"the end of the scan", 3*time.Minute, 300*time.Millisecond); err != nil {
		return err
	}

	if cfg.afterScan != "" {
		if err := runCommand(cfg.afterScan); err != nil {
			return fmt.Errorf("-after-scan: %w", err)
		}
	}

	// The rows the services come in on are below the fold of the page.
	if err := r.scrollTo(`#hosts-table`); err != nil {
		return err
	}

	if err := r.caption("1. Then hostnames and services: web page titles, Redis, NetBIOS and mDNS names"); err != nil {
		return err
	}

	ready := fmt.Sprintf("%s >= %d && %s >= %d", hostsWithService, cfg.services, hostsWithHostname, cfg.hostnames)
	if err := r.waitTrueWhileShooting(ready, "the services and hostnames", 4*time.Minute, 300*time.Millisecond); err != nil {
		return err
	}

	if err := r.point(`#hosts-table td.note-cell b`); err != nil {
		return err
	}

	return r.shot(3000 * time.Millisecond)
}

func sceneConflicts(r *recorder, _ config) error {
	if err := r.run(chromedp.Evaluate[chromedp.Void](`window.scrollTo(0, 0)`)); err != nil {
		return err
	}

	if err := r.caption("2. IP conflicts: two devices answer for one address"); err != nil {
		return err
	}

	if err := r.click(`#tabBar .tab[data-tab="conflicts"]`, `#conflicts-table tbody tr`); err != nil {
		return err
	}

	return r.shot(2000 * time.Millisecond)
}

func sceneSecurity(r *recorder, _ config) error {
	if err := r.caption("2. Security alerts: a laptop claims the gateway's address over ARP"); err != nil {
		return err
	}

	if err := r.click(`#tabBar .tab[data-tab="security"]`, ``); err != nil {
		return err
	}

	if err := r.waitTrueWhileShooting(`document.querySelectorAll("#arp-alert-table tbody tr").length > 0`,
		"an ARP spoofing alert", time.Minute, 300*time.Millisecond); err != nil {
		return err
	}

	if err := r.point(`#arp-alert-table tbody tr td`); err != nil {
		return err
	}

	return r.shot(2000 * time.Millisecond)
}

// sceneProtocols shows each protocol tab that has rows in it. A tab that has
// none is left out and said so on the log.
func sceneProtocols(r *recorder, _ config) error {
	tabs := []struct{ tab, caption, rows string }{
		{"dhcp", "3. DHCP servers and what they offer", `#dhcp-table tbody tr`},
		{"protocols", "3. HSRP and VRRP routers", `#hsrp-table tbody tr, #vrrp-table tbody tr`},
		{"discovery", "3. LLDP and CDP neighbours", `#lldp-table tbody tr, #cdp-table tbody tr`},
	}

	for _, tab := range tabs {
		var rows int

		if err := r.run(into(chromedp.Evaluate[int](fmt.Sprintf("document.querySelectorAll(%q).length", tab.rows)), &rows)); err != nil {
			return err
		}

		if rows == 0 {
			log.Printf("the %s tab has no rows; it is left out", tab.tab)

			continue
		}

		if err := r.caption(tab.caption); err != nil {
			return err
		}

		if err := r.click(fmt.Sprintf(`#tabBar .tab[data-tab=%q]`, tab.tab), ``); err != nil {
			return err
		}

		if err := r.shot(1800 * time.Millisecond); err != nil {
			return err
		}
	}

	return nil
}

func sceneIPv6(r *recorder, _ config) error {
	if err := r.caption("4. Switch the view to IPv6, and back"); err != nil {
		return err
	}

	if err := r.click(`#tabBar .tab[data-tab="hosts"]`, ``); err != nil {
		return err
	}

	for _, mode := range []string{"ipv6", "ipv4"} {
		if err := r.choose(`#viewSelect`, mode); err != nil {
			return err
		}

		want := fmt.Sprintf(`rawHosts.length > 0 && rawHosts.every(h => (h.ip.indexOf(":") !== -1) === %t)`, mode == "ipv6")
		if err := r.waitTrue(want, mode+" hosts in the list", 20*time.Second); err != nil {
			return err
		}

		time.Sleep(500 * time.Millisecond)

		if err := r.overlay("window.__demo.hide()"); err != nil {
			return err
		}

		if err := r.shot(2000 * time.Millisecond); err != nil {
			return err
		}
	}

	return nil
}

// sceneCompare exports a JSON snapshot from the Export / Compare page, has
// the demo network change, and compares the snapshot with what the scanner
// sees now on the same page.
func sceneCompare(r *recorder, cfg config) error {
	if err := r.caption("5. Export a snapshot of everything as JSON"); err != nil {
		return err
	}

	before, err := os.ReadDir(r.downloads)
	if err != nil {
		return err
	}

	if err := r.click(`#btnData`, ``); err != nil {
		return err
	}

	if err := r.shot(800 * time.Millisecond); err != nil {
		return err
	}

	if err := r.click(`#btnExportJSON`, ``); err != nil {
		return err
	}

	file, err := r.waitDownload(before, ".json", 20*time.Second)
	if err != nil {
		return err
	}

	var snap struct {
		Hosts []json.RawMessage `json:"hosts"`
	}

	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}

	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("reading the export %s: %w", file, err)
	}

	if err := r.toast(fmt.Sprintf("Saved %s (%d hosts)", filepath.Base(file), len(snap.Hosts))); err != nil {
		return err
	}

	if err := r.shot(1800 * time.Millisecond); err != nil {
		return err
	}

	if err := r.toast(""); err != nil {
		return err
	}

	// Back to the dashboard to watch the change arrive in the host list.
	if err := r.click(`#btnDashboard`, ``); err != nil {
		return err
	}

	if cfg.change != "" {
		if err := r.caption("5. A new camera joins the network"); err != nil {
			return err
		}

		if err := runCommand(cfg.change); err != nil {
			return fmt.Errorf("-change: %w", err)
		}

		if cfg.changeIP != "" {
			seen := fmt.Sprintf(`rawHosts.some(h => h.ip === %q)`, cfg.changeIP)
			if err := r.waitTrueWhileShooting(seen, cfg.changeIP+" in the host list", 2*time.Minute, 300*time.Millisecond); err != nil {
				return err
			}
		}
	}

	if err := r.caption("5. Compare the snapshot with now"); err != nil {
		return err
	}

	if err := r.click(`#btnData`, ``); err != nil {
		return err
	}

	if err := r.point(`#compareDrop`); err != nil {
		return err
	}

	if err := r.shot(600 * time.Millisecond); err != nil {
		return err
	}

	if err := r.run(chromedp.SetUploadFiles(chromedp.CSS(`#compareFile`), []string{file}, chromedp.NodeReady)); err != nil {
		return err
	}

	if err := r.waitVisible(`#compareBody .cmp-summary`, 20*time.Second); err != nil {
		return err
	}

	if err := r.overlay("window.__demo.hide()"); err != nil {
		return err
	}

	if err := r.shot(3000 * time.Millisecond); err != nil {
		return err
	}

	return r.click(`#btnDashboard`, ``)
}

// sceneSettingsGeneral opens the settings and changes a value that only takes
// effect on a restart, so the card of the values waiting for one comes up.
func sceneSettingsGeneral(r *recorder, cfg config) error {
	caption := "6. Settings: a changed value waits for a restart"
	if cfg.exclude != "" {
		caption = "6. Settings: a scan exclusion applies at once, a changed rate waits for a restart"
	}

	if err := r.caption(caption); err != nil {
		return err
	}

	if err := r.click(`#btnSettings`, `#set-probeRate`); err != nil {
		return err
	}

	if err := r.waitTrue(`document.getElementById("set-probeRate").value !== ""`, "the general settings", 10*time.Second); err != nil {
		return err
	}

	r.pause(1200 * time.Millisecond)

	if err := r.run(chromedp.Evaluate[chromedp.Void](`document.getElementById("set-probeRate").value = ""`)); err != nil {
		return err
	}

	if err := r.typeInto(`#set-probeRate`, "200", 1); err != nil {
		return err
	}

	// The rule goes on a line of its own after what the list holds.
	if cfg.exclude != "" {
		if err := r.run(chromedp.Evaluate[chromedp.Void](`(function (el) {
  if (el.value !== "" && !el.value.endsWith("\n")) { el.value += "\n"; }
  el.setSelectionRange(el.value.length, el.value.length);
})(document.getElementById("set-scanExclude"))`)); err != nil {
			return err
		}

		if err := r.typeInto(`#set-scanExclude`, cfg.exclude, 15); err != nil {
			return err
		}
	}

	if err := r.click(`#btnGeneralSave`, `#restartCard`); err != nil {
		return err
	}

	if err := r.run(chromedp.Evaluate[chromedp.Void](`window.scrollTo(0, 0)`)); err != nil {
		return err
	}

	if err := r.point(`#restartCard`); err != nil {
		return err
	}

	return r.shot(2000 * time.Millisecond)
}

func sceneSettingsLogs(r *recorder, _ config) error {
	if err := r.caption("6. The log, live, with a level filter and a search"); err != nil {
		return err
	}

	if err := r.settingsTab("logs", ``); err != nil {
		return err
	}

	if err := r.waitTrue(`document.querySelectorAll("#logView > *").length > 0`, "the log lines", 15*time.Second); err != nil {
		return err
	}

	if err := r.run(chromedp.Evaluate[chromedp.Void](
		`document.getElementById("logView").scrollIntoView({block: "end"})`)); err != nil {
		return err
	}

	return r.shot(3000 * time.Millisecond)
}

// sceneSettingsSSH adds a Linux host that is on the scanned network and on
// one net-finder cannot reach, approves its host key, watches the collection
// start and shows the hosts of the other network in the host list.
func sceneSettingsSSH(r *recorder, cfg config) error {
	if cfg.sshAddress == "" || cfg.sshUser == "" || cfg.sshPassword == "" {
		return errors.New("-ssh-address, -ssh-user and -ssh-password are needed")
	}

	if err := r.caption("6. SSH collection: add a host that is on another network as well"); err != nil {
		return err
	}

	if err := r.settingsTab("ssh", `#btnSSHNew`); err != nil {
		return err
	}

	if err := r.click(`#btnSSHNew`, `#ssh-name`); err != nil {
		return err
	}

	for _, field := range []struct {
		sel, text string
		chunk     int
	}{
		{`#ssh-name`, cfg.sshName, 5},
		{`#ssh-address`, cfg.sshAddress, 7},
		{`#ssh-user`, cfg.sshUser, 6},
		// Dots; one frame is enough.
		{`#ssh-password`, cfg.sshPassword, len(cfg.sshPassword)},
	} {
		if err := r.typeInto(field.sel, field.text, field.chunk); err != nil {
			return err
		}
	}

	if err := r.click(`#btnSSHSave`, `#sshList .alert-list-item`); err != nil {
		return err
	}

	target := fmt.Sprintf(`sshTargets.find(t => t.name === %q)`, cfg.sshName)

	if err := r.caption("6. Check the fingerprint of its host key and approve it"); err != nil {
		return err
	}

	if err := r.waitTrueWhileShooting(fmt.Sprintf(`!!(%s || {}).pendingHostKeyFingerprint`, target),
		"the host key waiting for approval", time.Minute, 300*time.Millisecond); err != nil {
		return r.sshFailure(target, err)
	}

	if err := r.point(`#sshList .cert-fp`); err != nil {
		return err
	}

	if err := r.shot(1500 * time.Millisecond); err != nil {
		return err
	}

	// The fingerprint is on the page already; Chrome's own dialog is not in
	// the screenshots, so it is answered before it would open.
	if err := r.run(chromedp.Evaluate[chromedp.Void](`window.confirm = () => true`)); err != nil {
		return err
	}

	if err := r.click(`#sshList .alert-list-item button.btn-warning`, ``); err != nil {
		return err
	}

	if err := r.caption("6. nf-agent runs on it and reports the hosts it sees on its links"); err != nil {
		return err
	}

	collecting := fmt.Sprintf(`((%s || {}).status || {}).state === "collecting" && %s.status.hosts > 0`, target, target)
	if err := r.waitTrueWhileShooting(collecting, "the collection", 2*time.Minute, 300*time.Millisecond); err != nil {
		return r.sshFailure(target, err)
	}

	// The list is read again every 5 seconds: let the count go up a few
	// times.
	for range 8 {
		if err := r.shotIfChanged(300 * time.Millisecond); err != nil {
			return err
		}

		time.Sleep(time.Second)
	}

	if err := r.point(`#sshList .ssh-status`); err != nil {
		return err
	}

	if err := r.shot(1500 * time.Millisecond); err != nil {
		return err
	}

	if err := r.caption(fmt.Sprintf("6. Hosts Net Finder cannot reach, with MACs and vendors, from [SSH: %s]", cfg.sshName)); err != nil {
		return err
	}

	if err := r.click(`#btnDashboard`, `#dashboardView`); err != nil {
		return err
	}

	if err := r.click(`#tabBar .tab[data-tab="hosts"]`, ``); err != nil {
		return err
	}

	expect := splitList(cfg.sshExpect)
	if len(expect) == 0 {
		return nil
	}

	quoted, err := json.Marshal(expect)
	if err != nil {
		return err
	}

	listed := fmt.Sprintf(`%s.every(ip => rawHosts.some(h => h.ip === ip && (h.sources || []).includes(%q)))`, quoted, cfg.sshName)
	if err := r.waitTrueWhileShooting(listed, "the hosts of the SSH target in the host list", 2*time.Minute, 300*time.Millisecond); err != nil {
		return err
	}

	if err := r.pointRow(expect[0], `.ssh-source-badge`); err != nil {
		return err
	}

	if err := r.shot(2500 * time.Millisecond); err != nil {
		return err
	}

	// The host the general settings scene put on the exclusion list, when
	// it is among them.
	excluded := ""

	if err := r.run(into(chromedp.Evaluate[string](fmt.Sprintf(
		`(rawHosts.find(h => %s.includes(h.ip) && h.excluded && !h.hostname) || {}).ip || ""`, quoted)), &excluded)); err != nil {
		return err
	}

	if excluded == "" {
		log.Printf("no host of the SSH target is on the scan exclusion list; its name cell is not shown")

		return nil
	}

	if err := r.caption("6. One on the scan exclusion list: listed as heard, never probed"); err != nil {
		return err
	}

	if err := r.pointRow(excluded, `.hostname-cell .excluded-badge`); err != nil {
		return err
	}

	return r.shot(2000 * time.Millisecond)
}

// sshFailure is err with where the collection from target stands, so that a
// scene that gave up says why.
func (r *recorder) sshFailure(target string, err error) error {
	var status string

	_ = r.run(into(chromedp.Evaluate[string](fmt.Sprintf(`JSON.stringify((%s || {}).status || null)`, target)), &status))

	return fmt.Errorf("%w (status of the target: %s)", err, status)
}

// pointRow puts the pointer on inner in the host list row of ip, which is
// found and pointed at in one go since the list is drawn again every few
// seconds.
func (r *recorder) pointRow(ip, inner string) error {
	var found bool

	js := fmt.Sprintf(`(function (ip, inner) {
  var row = [...document.querySelectorAll("#hosts-table tbody tr")].find(tr =>
    tr.children.length > 1 && tr.children[1].textContent.split(" ")[0] === ip);
  if (!row) { return false; }
  row.id = "demo-row";
  return window.__demo.point("#demo-row " + inner);
})(%q, %q)`, ip, inner)

	if err := r.run(into(chromedp.Evaluate[bool](overlay+js), &found)); err != nil {
		return err
	}

	if !found {
		return fmt.Errorf("the host list has no row of %s with %s", ip, inner)
	}

	return nil
}

// splitList is the items of a comma-separated list, with the empty ones left
// out.
func splitList(s string) []string {
	var out []string

	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}

	return out
}

func sceneSettingsHTTPS(r *recorder, _ config) error {
	if err := r.caption("6. HTTPS: the certificate the UI is served with"); err != nil {
		return err
	}

	if err := r.settingsTab("https", `#certFp`); err != nil {
		return err
	}

	if err := r.run(chromedp.Evaluate[chromedp.Void](
		`document.querySelector(".cert-table").scrollIntoView({block: "center"})`)); err != nil {
		return err
	}

	if err := r.point(`#certDays`); err != nil {
		return err
	}

	return r.shot(2500 * time.Millisecond)
}

// sceneSettingsUsers shows the users with their roles and adds an operator,
// confirmed with the admin's own password.
func sceneSettingsUsers(r *recorder, cfg config) error {
	if err := r.caption("6. Users and roles: the admin adds an operator"); err != nil {
		return err
	}

	if err := r.settingsTab("users", `#userList .alert-list-item`); err != nil {
		return err
	}

	if err := r.point(`#userList .alert-list-item`); err != nil {
		return err
	}

	if err := r.shot(1200 * time.Millisecond); err != nil {
		return err
	}

	if err := r.typeInto(`#userAddName`, demoUser, 4); err != nil {
		return err
	}

	if err := r.choose(`#userAddRole`, "operator"); err != nil {
		return err
	}

	// The passwords show as dots; one frame each is enough.
	for _, field := range []struct{ sel, text string }{
		{`#userAddPass`, demoUserPassword},
		{`#userAddPass2`, demoUserPassword},
		{`#userAddCur`, cfg.accountPassword},
	} {
		if err := r.typeInto(field.sel, field.text, len(field.text)); err != nil {
			return err
		}
	}

	if err := r.click(`#btnUserAdd`, ``); err != nil {
		return err
	}

	added := fmt.Sprintf(`[...document.querySelectorAll("#userList .alert-list-item strong")].some(s => s.textContent === %q)`, demoUser)
	if err := r.waitTrue(added+` || document.querySelector("#userAddMsg .alert-msg-err") !== null`,
		"the new user in the list", 10*time.Second); err != nil {
		return err
	}

	var ok bool

	if err := r.run(into(chromedp.Evaluate[bool](added), &ok)); err != nil {
		return err
	}

	if !ok {
		var msg string

		_ = r.run(into(chromedp.Evaluate[string](`document.getElementById("userAddMsg").textContent`), &msg))

		return fmt.Errorf("adding the user %s: %s", demoUser, msg)
	}

	// Mark the new user's row so that the pointer can be put on it.
	if err := r.run(chromedp.Evaluate[chromedp.Void](fmt.Sprintf(`[...document.querySelectorAll("#userList .alert-list-item")]
  .find(item => item.querySelector("strong").textContent === %q).id = "demo-new-user"`, demoUser))); err != nil {
		return err
	}

	if err := r.point(`#demo-new-user`); err != nil {
		return err
	}

	return r.shot(2200 * time.Millisecond)
}

// sceneSettingsBackup exports the settings to a file sealed with a password
// of the demo's own.
func sceneSettingsBackup(r *recorder, cfg config) error {
	if err := r.caption("6. Backup: export the settings, sealed with a file password"); err != nil {
		return err
	}

	if err := r.settingsTab("backup", `#bkExpPass`); err != nil {
		return err
	}

	before, err := os.ReadDir(r.downloads)
	if err != nil {
		return err
	}

	for _, field := range []struct{ sel, text string }{
		{`#bkExpPass`, demoFilePassword},
		{`#bkExpPass2`, demoFilePassword},
		{`#bkExpCur`, cfg.accountPassword},
	} {
		if err := r.typeInto(field.sel, field.text, len(field.text)); err != nil {
			return err
		}
	}

	if err := r.click(`#btnBackupExport`, ``); err != nil {
		return err
	}

	if _, err := r.waitDownload(before, ".nfsettings", 20*time.Second); err != nil {
		return err
	}

	if err := r.waitTrue(`document.querySelector("#backupExportMsg .alert-msg-ok") !== null`,
		"the message that the settings file was saved", 10*time.Second); err != nil {
		return err
	}

	if err := r.point(`#backupExportMsg`); err != nil {
		return err
	}

	return r.shot(2200 * time.Millisecond)
}

// sceneSettingsUpdate shows the Update tab. The demo network has no way out,
// so the tab says that no check has been made yet; Check now is not pressed.
func sceneSettingsUpdate(r *recorder, _ config) error {
	if err := r.caption("6. Update: the running version and the latest release"); err != nil {
		return err
	}

	if err := r.settingsTab("update", `#updRows tr`); err != nil {
		return err
	}

	// The tab and the version table both in sight, now that the tab is
	// drawn.
	if err := r.run(chromedp.Evaluate[chromedp.Void](settingsTabBarInSight)); err != nil {
		return err
	}

	if err := r.point(`#updRows tr`); err != nil {
		return err
	}

	return r.shot(2500 * time.Millisecond)
}

func sceneDark(r *recorder, _ config) error {
	if err := r.caption("7. And a dark mode"); err != nil {
		return err
	}

	if err := r.click(`#btnDashboard`, `#dashboardView`); err != nil {
		return err
	}

	if err := r.click(`#tabBar .tab[data-tab="hosts"]`, ``); err != nil {
		return err
	}

	if err := r.click(`label.theme-toggle`, ``); err != nil {
		return err
	}

	if err := r.waitTrue(`document.documentElement.getAttribute("data-theme") === "dark"`, "the dark theme", 5*time.Second); err != nil {
		return err
	}

	return r.shot(2000 * time.Millisecond)
}

// settingsTabBarInSight scrolls the page so that the settings tab bar is just
// below the page header.
const settingsTabBarInSight = `window.scrollBy(0, document.getElementById("settingsTabBar").getBoundingClientRect().top - 84)`

// settingsTab opens the settings tab named, and waits for then as click does.
// It goes to the settings first when a scene before it has not, so that a
// settings scene can be recorded alone.
func (r *recorder) settingsTab(tab, then string) error {
	var shown bool

	if err := r.run(into(chromedp.Evaluate[bool](`document.getElementById("settingsView").style.display !== "none"`), &shown)); err != nil {
		return err
	}

	if !shown {
		if err := r.click(`#btnSettings`, `#settingsTabBar .tab`); err != nil {
			return err
		}
	}

	// The page header stays on top while the page scrolls, and a tab bar
	// under it takes no click: put the tab bar just below it.
	if err := r.run(chromedp.Evaluate[chromedp.Void](settingsTabBarInSight)); err != nil {
		return err
	}

	return r.click(fmt.Sprintf(`#settingsTabBar .tab[data-settings-tab=%q]`, tab), then)
}

// runCommand runs a shell command of run.sh and says what it printed when it
// fails.
func runCommand(command string) error {
	out, err := exec.Command("sh", "-c", command).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", command, err, bytes.TrimSpace(out))
	}

	return nil
}

type frame struct {
	file string
	hold time.Duration
}

type recorder struct {
	ctx       context.Context
	dir       string
	downloads string
	initial   string
	frames    []frame
	last      []byte

	// off runs the steps without taking frames, for the scenes that are
	// needed but not picked.
	off bool

	// pace is how many times as long every hold is as the step asks for, so
	// that the whole recording plays slower or quicker at once.
	pace float64
}

func (r *recorder) run(steps ...chromedp.Action[chromedp.Void]) error {
	return chromedp.Do(r.ctx, steps...)
}

// into is action with its value put in v rather than returned, so that it runs
// in one r.run with the steps around it.
func into[T any](action chromedp.Action[T], v *T) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		value, err := action(ctx, t)
		if err != nil {
			return chromedp.Void{}, err
		}

		*v = value

		return chromedp.Void{}, nil
	}
}

// navigate loads url, and loads it again when Chrome gave up on it because the
// network of the machine changed under it. Starting a container adds an
// interface to this machine a second or so later, and a load that is in
// flight at that moment fails with ERR_NETWORK_CHANGED.
func (r *recorder) navigate(url string) error {
	var err error

	for range 3 {
		err = r.run(chromedp.Navigate(url))
		if err == nil || !strings.Contains(err.Error(), "ERR_NETWORK_CHANGED") {
			return err
		}

		time.Sleep(2 * time.Second)
	}

	return err
}

// shot saves what the viewport shows and holds it for hold. A frame that is the
// same as the one before it only lengthens that one.
func (r *recorder) shot(hold time.Duration) error {
	return r.shotFor(r.held(hold))
}

// shotFor is shot for a hold that -pace does not stretch.
func (r *recorder) shotFor(hold time.Duration) error {
	if r.off {
		return nil
	}

	var png []byte

	if err := r.run(into(chromedp.CaptureScreenshot(), &png)); err != nil {
		return err
	}

	if len(r.frames) > 0 && bytes.Equal(png, r.last) {
		r.frames[len(r.frames)-1].hold += hold

		return nil
	}

	name := fmt.Sprintf("%05d.png", len(r.frames)+1)

	if err := os.WriteFile(filepath.Join(r.dir, name), png, 0o644); err != nil {
		return err
	}

	r.frames = append(r.frames, frame{file: name, hold: hold})
	r.last = png

	return nil
}

// waitSpeedup is how many times faster than asked a wait plays back. The
// progress card's clock and bar change every second, so every frame of a
// wait is kept, and played at length a scan of half a minute would fill
// half a minute of the GIF.
const waitSpeedup = 4

// shotIfChanged is shot for a frame that differs from the one before it, and
// nothing for one that does not. It is what a wait records, so the hold is
// cut by waitSpeedup and not stretched by -pace.
func (r *recorder) shotIfChanged(hold time.Duration) error {
	if r.off {
		return nil
	}

	var png []byte

	if err := r.run(into(chromedp.CaptureScreenshot(), &png)); err != nil {
		return err
	}

	if len(r.frames) > 0 && bytes.Equal(png, r.last) {
		return nil
	}

	return r.shotFor(hold / waitSpeedup)
}

func (r *recorder) hold(d time.Duration) {
	if !r.off && len(r.frames) > 0 {
		r.frames[len(r.frames)-1].hold += r.held(d)
	}
}

func (r *recorder) held(d time.Duration) time.Duration {
	return time.Duration(float64(d) * r.pace)
}

func (r *recorder) pause(d time.Duration) {
	if err := r.shot(d); err != nil {
		r.hold(d)
	}
}

const overlay = `(function () {
  if (window.__demo) { return; }
  window.__demo = {
    caption: function (text) {
      var el = document.getElementById("demo-caption");
      if (!el) {
        el = document.createElement("div");
        el.id = "demo-caption";
        el.style.cssText = "position:fixed;left:50%;bottom:22px;transform:translateX(-50%);" +
          "z-index:2147483647;pointer-events:none;white-space:nowrap;text-align:center;" +
          "background:rgba(97,65,214,0.94);color:#fff;font:600 22px system-ui,sans-serif;" +
          "padding:10px 24px;border-radius:12px;box-shadow:0 6px 24px rgba(0,0,0,0.4)";
        document.body.appendChild(el);
        document.body.style.paddingBottom = "100px";
      }
      el.textContent = text;
      el.style.display = text ? "block" : "none";
    },
    toast: function (text) {
      var el = document.getElementById("demo-toast");
      if (!el) {
        el = document.createElement("div");
        el.id = "demo-toast";
        el.style.cssText = "position:fixed;right:24px;top:84px;z-index:2147483647;pointer-events:none;" +
          "background:#1f2937;color:#fff;font:500 17px system-ui,sans-serif;" +
          "padding:10px 18px;border-radius:10px;box-shadow:0 6px 24px rgba(0,0,0,0.35)";
        document.body.appendChild(el);
      }
      el.textContent = "↓ " + text;
      el.style.display = text ? "block" : "none";
    },
    point: function (selector) {
      var target = document.querySelector(selector);
      if (!target) { return false; }
      var box = target.getBoundingClientRect();
      if (box.top < 0 || box.bottom > window.innerHeight - 100) {
        target.scrollIntoView({ block: "center" });
        box = target.getBoundingClientRect();
      }
      var dot = document.getElementById("demo-cursor");
      if (!dot) {
        dot = document.createElement("div");
        dot.id = "demo-cursor";
        dot.style.cssText = "position:fixed;width:26px;height:26px;margin:-13px 0 0 -13px;" +
          "border-radius:50%;z-index:2147483647;pointer-events:none;" +
          "background:rgba(255,200,40,0.55);border:2px solid #ffc828";
        document.body.appendChild(dot);
      }
      dot.style.left = (box.left + box.width / 2) + "px";
      dot.style.top = (box.top + box.height / 2) + "px";
      dot.style.display = "block";
      return true;
    },
    hide: function () {
      var dot = document.getElementById("demo-cursor");
      if (dot) { dot.style.display = "none"; }
    }
  };
})();`

func (r *recorder) overlay(call string) error {
	return r.run(chromedp.Evaluate[chromedp.Void](overlay + call))
}

func (r *recorder) caption(text string) error {
	return r.overlay(fmt.Sprintf("window.__demo.caption(%q)", text))
}

// scrollTo scrolls the page so that sel starts at its top.
func (r *recorder) scrollTo(sel string) error {
	return r.run(chromedp.Evaluate[chromedp.Void](fmt.Sprintf(
		`window.scrollBy(0, document.querySelector(%q).getBoundingClientRect().top - 8)`, sel)))
}

func (r *recorder) toast(text string) error {
	return r.overlay(fmt.Sprintf("window.__demo.toast(%q)", text))
}

func (r *recorder) point(sel string) error {
	var found bool

	if err := r.run(into(chromedp.Evaluate[bool](overlay+fmt.Sprintf("window.__demo.point(%q)", sel)), &found)); err != nil {
		return err
	}

	if !found {
		return fmt.Errorf("nothing on the page matches %s", sel)
	}

	return nil
}

// typeInto types text a few characters at a time, with a frame after each, so
// that the recording shows it being typed.
func (r *recorder) typeInto(sel, text string, chunk int) error {
	if err := r.waitVisible(sel, 20*time.Second); err != nil {
		return err
	}

	if err := r.point(sel); err != nil {
		return err
	}

	if err := r.run(chromedp.Focus(chromedp.CSS(sel))); err != nil {
		return err
	}

	runes := []rune(text)

	if r.off {
		chunk = len(runes)
	}

	for start := 0; start < len(runes); start += chunk {
		end := min(start+chunk, len(runes))

		if err := r.run(chromedp.SendKeys(chromedp.CSS(sel), string(runes[start:end]))); err != nil {
			return err
		}

		if err := r.shot(90 * time.Millisecond); err != nil {
			return err
		}
	}

	r.hold(300 * time.Millisecond)

	return nil
}

// click puts the pointer on sel, clicks it and waits for then to be on the
// page. An empty then waits for nothing.
func (r *recorder) click(sel, then string) error {
	if err := r.waitVisible(sel, 20*time.Second); err != nil {
		return err
	}

	if err := r.point(sel); err != nil {
		return err
	}

	if err := r.shot(350 * time.Millisecond); err != nil {
		return err
	}

	if err := r.run(chromedp.Click(chromedp.CSS(sel))); err != nil {
		return err
	}

	if then != "" {
		if err := r.waitVisible(then, 20*time.Second); err != nil {
			return fmt.Errorf("after clicking %s: %w", sel, err)
		}
	}

	time.Sleep(300 * time.Millisecond)

	if err := r.overlay("window.__demo.hide()"); err != nil {
		return err
	}

	return r.shot(300 * time.Millisecond)
}

// choose picks value in the select sel the way a user does, which runs its
// onchange.
func (r *recorder) choose(sel, value string) error {
	if err := r.point(sel); err != nil {
		return err
	}

	if err := r.shot(350 * time.Millisecond); err != nil {
		return err
	}

	return r.run(chromedp.Evaluate[chromedp.Void](fmt.Sprintf(`(function (el, v) {
  el.value = v;
  el.dispatchEvent(new Event("change", { bubbles: true }));
})(document.querySelector(%q), %q)`, sel, value)))
}

// waitDownload waits for a file ending in ext that was not in the downloads
// directory before, and for Chrome to have finished writing it.
func (r *recorder) waitDownload(before []os.DirEntry, ext string, limit time.Duration) (string, error) {
	old := map[string]bool{}
	for _, e := range before {
		old[e.Name()] = true
	}

	deadline := time.Now().Add(limit)

	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(r.downloads)
		if err != nil {
			return "", err
		}

		for _, e := range entries {
			if !old[e.Name()] && strings.HasSuffix(e.Name(), ext) {
				return filepath.Join(r.downloads, e.Name()), nil
			}
		}

		time.Sleep(200 * time.Millisecond)
	}

	return "", fmt.Errorf("no %s file was saved in %s within %s", ext, r.downloads, limit)
}

// waitVisible waits for sel to be visible on the page for at most limit.
func (r *recorder) waitVisible(sel string, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(r.ctx, limit)
	defer cancel()

	if err := chromedp.Do(ctx, chromedp.WaitVisible(chromedp.CSS(sel))); err != nil {
		return fmt.Errorf("waiting for %s: %w", sel, err)
	}

	return nil
}

// waitTrueWhileShooting takes a frame a second until expr is true on the page.
// A frame that differs from the one before it is held for hold; one that does
// not adds nothing, so a wait in which nothing moves takes no time in the GIF.
// what names what was waited for when it never is.
func (r *recorder) waitTrueWhileShooting(expr, what string, limit, hold time.Duration) error {
	deadline := time.Now().Add(limit)

	for time.Now().Before(deadline) {
		var found bool

		if err := r.run(into(chromedp.Evaluate[bool](expr), &found)); err != nil {
			return err
		}

		if found {
			return r.shot(500 * time.Millisecond)
		}

		if err := r.shotIfChanged(hold); err != nil {
			return err
		}

		time.Sleep(time.Second)
	}

	return fmt.Errorf("%s did not show up within %s", what, limit)
}

// waitTrue waits until expr is true on the page without taking frames.
func (r *recorder) waitTrue(expr, what string, limit time.Duration) error {
	deadline := time.Now().Add(limit)

	for time.Now().Before(deadline) {
		var found bool

		if err := r.run(into(chromedp.Evaluate[bool](expr), &found)); err != nil {
			return err
		}

		if found {
			return nil
		}

		time.Sleep(100 * time.Millisecond)
	}

	return fmt.Errorf("waited %s for %s", limit, what)
}

// writeList writes frames.txt in the form the ffmpeg concat demuxer reads. The
// last frame is named twice because the demuxer drops the hold of the last
// entry.
func (r *recorder) writeList() error {
	if len(r.frames) == 0 {
		return errors.New("no frames were taken")
	}

	var list strings.Builder

	for _, f := range r.frames {
		fmt.Fprintf(&list, "file '%s'\nduration %.3f\n", f.file, f.hold.Seconds())
	}

	fmt.Fprintf(&list, "file '%s'\n", r.frames[len(r.frames)-1].file)

	return os.WriteFile(filepath.Join(r.dir, "frames.txt"), []byte(list.String()), 0o644)
}
