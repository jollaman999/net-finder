package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"net-finder/internal/agentbin"
	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/collect"
	"net-finder/internal/db"
	"net-finder/internal/hostname"
	"net-finder/internal/install"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
	"net-finder/internal/scanner"
	"net-finder/internal/server"
	"net-finder/internal/settings"
	"net-finder/internal/sshtarget"
	"net-finder/internal/tlscert"
)

var version string

func main() {
	logx.CaptureStdlib()
	d := settings.Defaults()
	ifaceName := flag.String("i", d.Interface, "network interface (auto-detect if not specified)")
	// The -s default is settings.Defaults().Subnets, which is empty.
	subnetStr := flag.String("s", "", "subnets to scan (comma-separated, e.g. 192.168.1.0/24,10.0.0.0/24)")
	port := flag.Int("p", d.Port, "web server port")
	autoScan := flag.Bool("auto", d.AutoScan, "auto scan on start")
	ipModeStr := flag.String("mode", d.Mode, "IP version: ipv4, ipv6, both")
	arpRate := flag.Int("arp-rate", d.ARPRate, "max ARP packets/sec (keep low to avoid Dynamic ARP Inspection)")
	probeRate := flag.Int("probe-rate", d.ProbeRate, "max routed L3 liveness probes per sec")
	portScanRate := flag.Int("portscan-rate", d.PortscanRate, "ceiling for the adaptive connect-scan rate in conns/sec (fallback service scan)")
	synRate := flag.Int("syn-rate", d.SYNRate, "SYN-scan send rate in packets/sec (full 1-65535 sweep)")
	learnedSubnets := flag.Int("learned-subnets", d.LearnedSubnets, "max subnets taken from the ARP heard at the start, and again max learned from ARP (IPv4) and from NDP (IPv6) while running")
	httpsOn := flag.Bool("https", d.HTTPS.Enabled, "serve the web UI over HTTPS (-https=false serves plain HTTP, e.g. when the certificate cannot be used)")
	resetPassword := flag.Bool("reset-password", false, "write a new initial password file to set up a web UI administrator (other users are kept) and exit")
	installFlag := flag.Bool("install", false, "put this executable in place as the net-finder systemd service and start it,\n"+
		"keeping its data in "+install.ServiceConfigDir+". The other flags given go into the unit.\n"+
		"Takes the latest release from GitHub when it checks out, else this executable")
	binPath := flag.String("bin", "", "with -install, where the executable goes (default "+install.Defaults().ExecutablePath+")")
	fromUpdate := flag.Bool(fromUpdateFlag, false, "with -install, install the release or nothing (the service starts its updates with it)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Net Finder\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n  sudo %s [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		printShownFlags(os.Stderr)
		fmt.Fprintf(os.Stderr, "\nA flag given here wins over the same setting saved from the web UI\n"+
			"(kept in ~/.config/net-finder/%s).\n", db.File)
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  sudo %s -i eth0 -s 192.168.1.0/24\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -p 9090\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -auto=false\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -mode ipv6\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -install -i eth0\n", os.Args[0])
	}

	flag.Parse()

	// A rate of 0 or less used to mean "no limit" in the limiter, so a typo
	// like -syn-rate 0 sent as fast as the NIC allows. A -p of 0 listened on
	// a port the kernel picked.
	if err := checkFlagRanges([]flagRange{
		{"p", "port", *port},
		{"arp-rate", "arpRate", *arpRate},
		{"probe-rate", "probeRate", *probeRate},
		{"portscan-rate", "portscanRate", *portScanRate},
		{"syn-rate", "synRate", *synRate},
		{"learned-subnets", "learnedSubnets", *learnedSubnets},
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if os.Getuid() != 0 {
		fmt.Fprintf(os.Stderr, "This program requires root privileges. Please run with sudo.\n")
		os.Exit(1)
	}

	if asked := installationAsked(*installFlag, *binPath, *fromUpdate); asked.asked() {
		os.Exit(runInstallation(asked, os.Stdout))
	}

	configDir, err := configDirPath()
	if err != nil {
		logx.Fatalf("Config directory: %v", err)
	}
	if *resetPassword {
		p, err := auth.ResetPassword(configDir)
		if err != nil {
			logx.Fatalf("Reset password: %v", err)
		}
		fmt.Printf("Restart net-finder, then log in with the password in %s\n"+
			"(leave the username empty) and choose an administrator's username and password.\n"+
			"The other users are kept.\n", p)
		return
	}

	// Users, settings, alert rules and the HTTPS certificate are kept in one
	// SQLite database in the config folder, the secrets in it sealed with
	// the key file beside it. What 4.x kept in files is moved in once.
	dbStore, err := db.Open(configDir)
	if err != nil {
		logx.Fatalf("Database: %v", err)
	}
	logx.Infof("Database: %s", dbStore.Path)

	// A flag given on the command line wins over the stored settings, which
	// win over the defaults. The flags given are locked in the web UI.
	store, err := settings.Load(dbStore, configDir)
	if err != nil {
		logx.Fatalf("Settings: %v", err)
	}
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	fromFlags := settings.Settings{General: settings.General{
		Port:           *port,
		Interface:      *ifaceName,
		Subnets:        *subnetStr,
		Mode:           string(models.ParseIPMode(*ipModeStr)),
		AutoScan:       *autoScan,
		ARPRate:        *arpRate,
		ProbeRate:      *probeRate,
		PortscanRate:   *portScanRate,
		SYNRate:        *synRate,
		LearnedSubnets: *learnedSubnets,
	}, HTTPS: settings.HTTPS{Enabled: *httpsOn}}
	run, locked := settings.Resolve(store.Get(), fromFlags, given)
	if lv, err := logx.ParseLevel(run.Log.Level); err == nil {
		logx.SetLevel(lv)
	}
	if lf := run.Log.File; lf.Enabled {
		path := settings.LogFilePath(configDir, run)
		fw, err := logx.OpenFile(logx.FileConfig{
			Path:       path,
			MaxSizeMB:  lf.MaxSizeMB,
			MaxBackups: lf.MaxBackups,
			MaxAgeDays: lf.MaxAgeDays,
			Compress:   lf.Compress,
		})
		if err != nil {
			logx.Errorf("Log file %s: %v (logging to stderr only)", path, err)
		} else {
			logx.SetFile(fw)
			logx.Infof("Log file: %s", path)
		}
	}
	if len(locked) > 0 {
		logx.Infof("Settings: %s (set on the command line: %s)", store.Path(), strings.Join(locked, ", "))
	} else {
		logx.Infof("Settings: %s", store.Path())
	}

	authMgr, initialPassPath, err := auth.New(dbStore, configDir)
	if err != nil {
		logx.Fatalf("Web UI account: %v", err)
	}
	if initialPassPath != "" {
		logx.Infof("No web UI account yet: log in with the password in %s (leave the username empty) to set one up", initialPassPath)
	}

	// The development build installs a release on its checksum alone.
	if install.DevBuild {
		logx.Warnf("This is a development build (-tags dev): an update is installed without checking the release signature")
	}
	// An update can be installed from the web UI only when this process is
	// the registered systemd service; elsewhere the Update tab only checks.
	updateExe, unitArgs := updateExecutable(configDir)
	var updates *server.UpdateHandler
	updates = server.NewUpdateHandler(version, updateExe != "", keptUpdateChecks(configDir, install.Check),
		func() error {
			return startUpdateInstall(updateExe, configDir, unitArgs, updates.InstallEnded)
		},
		func() bool { return install.InstallRunning(configDir) })
	keepUpdateLooks(configDir, updates)
	answerInstallProblemLeft(configDir, updates.InstallEndedBefore)
	go runUpdateChecks(context.Background(), store, updates, updateExe != "", configDir)

	certs := tlscert.New(dbStore, configDir)
	if run.HTTPS.Enabled {
		reason, err := certs.LoadOrCreate(time.Now())
		if err != nil {
			logx.Fatalf("HTTPS certificate in %s: %v (to serve plain HTTP instead, start with -https=false)", certs.Dir(), err)
		}
		if n := certs.Notice(); n != "" {
			logx.Infof("HTTPS certificate in %s: %s", certs.Dir(), n)
		}
		leaf := certs.Current().Leaf
		if reason != "" {
			logx.Infof("Made a new self-signed HTTPS certificate in %s: %s", certs.Dir(), reason)
		}
		logx.Infof("HTTPS certificate: SHA-256 %s, valid until %s, for %s",
			tlscert.Fingerprint(leaf), leaf.NotAfter.Format(time.RFC3339), strings.Join(tlscert.Hosts(leaf), ", "))
	} else {
		// Say why a certificate that is there cannot be used; having none
		// yet is normal while HTTPS is off.
		if problem := certs.Load(time.Now()); problem != "" && !strings.HasPrefix(problem, "there is no certificate") {
			logx.Infof("Stored HTTPS certificate in %s is not usable (%s); a new one is made when HTTPS is turned on", certs.Dir(), problem)
		}
		if n := certs.Notice(); n != "" {
			logx.Infof("HTTPS certificate in %s: %s", certs.Dir(), n)
		}
		logx.Infof("HTTPS is off (%s): the web UI is served over plain HTTP", store.Path())
	}

	mode := models.IPMode(run.Mode)

	// Global send-rate caps so the scanner can never burst hard enough to trip
	// switch storm-control or Dynamic ARP Inspection.
	netutil.SetARPRate(run.ARPRate)
	netutil.SetProbeRate(run.ProbeRate)
	// Addresses, subnets and MACs no probe is aimed at.
	if rules, err := settings.ScanExcludeRules(run); err == nil {
		netutil.SetExcludeRules(rules)
		if !rules.Empty() {
			logx.Infof("Scan exclusion list: %d rule(s)", rules.Len())
		}
	} else {
		logx.Warnf("Scan exclusion list not used: %v", err)
	}
	// Port scan starts conservatively and adapts up/down within [50, ceiling]
	// based on responsive-port latency.
	portScanStart := 200
	if run.PortscanRate < portScanStart {
		portScanStart = run.PortscanRate
	}
	netutil.EnablePortScanAdaptive(50, run.PortscanRate, portScanStart)
	netutil.SetSYNScanRate(run.SYNRate)
	protocol.SetMaxStartSubnets(run.LearnedSubnets)

	// The exemption below is keyed on the scan's source port alone, so pick one
	// nothing else on the host can be using and hold it for the run.
	if port, err := netutil.PickScanSrcPort(protocol.SYNScanSrcPort()); err != nil {
		logx.Warnf("Could not reserve a SYN scan source port (%v); staying on %d", err, protocol.SYNScanSrcPort())
	} else {
		protocol.SetSYNScanSrcPort(port)
	}

	// Take the exemption back down on the way out. The table is ours alone, so
	// leaving it behind would exempt a port no scan is using any more. The
	// handler is in place before the table exists, so a signal that arrives
	// in between still removes it. A hard kill leaves it; a later startup
	// clears it once nothing holds its port.
	stopSig := make(chan os.Signal, 1)
	signal.Notify(stopSig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-stopSig
		netutil.RemoveScanNotrack()
		logx.Infof("Received %v, shutting down", sig)
		os.Exit(0)
	}()
	// fatalf is logx.Fatalf for after the table is in place: os.Exit skips
	// deferred cleanup, so remove the table first.
	fatalf := func(format string, args ...any) {
		netutil.RemoveScanNotrack()
		logx.Fatalf(format, args...)
	}

	// The SYN scan sends through a raw socket, so without this conntrack
	// allocates an entry per probe and a full sweep fills the table, at which
	// point the kernel drops packets belonging to everything else on the box.
	// Only the scan's own port is exempted; the rest stays tracked.
	if err := netutil.InstallScanNotrack(protocol.SYNScanSrcPort()); err != nil {
		logx.Warnf("SYN scan is not exempt from conntrack (%v)", err)
		if limit, why := netutil.ConntrackSafeSYNRate(); limit > 0 && limit < run.SYNRate {
			logx.Warnf("Lowering -syn-rate from %d to %d so the sweep cannot fill the conntrack table (%s)", run.SYNRate, limit, why)
			netutil.SetSYNScanRate(limit)
		}
	}

	// Get network interface
	iface, err := netutil.GetInterfaceForMode(run.Interface, mode)
	if err != nil {
		fatalf("Failed to detect interface: %v", err)
	}

	// Link-local IPv6 targets can only be dialled with an interface zone.
	hostname.SetScanZone(iface.Name)
	// Addresses the kernel routes out of another interface get no SYN scan
	// or L3 probe.
	netutil.SetScanInterface(iface.Name)

	var localIP net.IP
	var localMAC net.HardwareAddr
	var subnets, heard []*net.IPNet

	// IPv4 init (if mode != IPv6)
	if mode != models.IPModeIPv6 {
		localIP, localMAC, err = netutil.GetInterfaceAddr(iface)
		if err != nil {
			if mode == models.IPModeIPv4 {
				fatalf("Failed to get interface address: %v", err)
			}
			logx.Warnf("No IPv4 address (proceeding with IPv6 only): %v", err)
		} else {
			if run.Subnets != "" {
				subnets = netutil.ParseSubnets(run.Subnets, iface)
			} else {
				subnets = netutil.ParseSubnets("", iface)
				discovered, err := protocol.DiscoverSubnets(iface, subnets, 5*time.Second)
				if err == nil {
					// A /24 inside the interface's own wider subnet is
					// already scanned with it.
					for _, s := range discovered {
						if !coveredBy(s, subnets) {
							subnets = append(subnets, s)
							heard = append(heard, s)
						}
					}
				}
				// Subnets behind a router send no ARP onto this link, so
				// neither of the above finds them; the routing table names
				// them. They are probed at L3, like any remote subnet.
				var routed []string
				for _, s := range netutil.RoutedSubnets(iface.Name) {
					if !coveredBy(s, subnets) {
						subnets = append(subnets, s)
						routed = append(routed, s.String())
					}
				}
				if len(routed) > 0 {
					logx.Infof("Routed subnets from the routing table: %s", strings.Join(routed, ", "))
				}
			}
		}
	}
	if localMAC == nil {
		localMAC = iface.HardwareAddr
	}

	// IPv6 init (if mode != IPv4)
	var localIPv6, linkLocalIPv6 net.IP
	var subnetsV6 []*net.IPNet
	if mode != models.IPModeIPv4 {
		globalIP, llIP, _, err := netutil.GetInterfaceAddrV6(iface)
		if err != nil {
			if mode == models.IPModeIPv6 {
				fatalf("Failed to get IPv6 address: %v", err)
			}
			logx.Warnf("No IPv6 address (proceeding with IPv4 only): %v", err)
		} else {
			localIPv6 = globalIP
			linkLocalIPv6 = llIP
			subnetsV6 = netutil.ParseSubnetsV6(run.Subnets, iface)
		}
	}

	if len(subnets) == 0 && len(subnetsV6) == 0 {
		fatalf("No subnets to scan. Use -s option to specify subnets.")
	}

	var subnetStrs []string
	for _, s := range subnets {
		subnetStrs = append(subnetStrs, s.String())
	}
	for _, s := range subnetsV6 {
		subnetStrs = append(subnetStrs, s.String())
	}

	logx.Infof("Mode: %s", mode)
	logx.Infof("Interface: %s (MAC: %s)", iface.Name, localMAC)
	if localIP != nil {
		logx.Infof("IPv4: %s", localIP)
	}
	if localIPv6 != nil {
		logx.Infof("IPv6: %s", localIPv6)
	}
	if linkLocalIPv6 != nil {
		logx.Infof("IPv6 link-local: %s", linkLocalIPv6)
	}
	logx.Infof("Subnets: %s", strings.Join(subnetStrs, ", "))

	// Initialize alert manager and scanner
	alertMgr, err := alert.NewAlertManager(dbStore, configDir)
	if err != nil {
		logx.Fatalf("Alert rules: %v", err)
	}
	sshTargets, err := sshtarget.New(dbStore)
	if err != nil {
		logx.Fatalf("SSH targets: %v", err)
	}
	sc := scanner.NewScanner(iface, localIP, localIPv6, linkLocalIPv6, localMAC, subnets, subnetsV6, mode, alertMgr)
	sc.SetHeardSubnets(heard)

	// The SSH targets are collected from while a scan runs. A net-finder
	// built without `make agents` holds no nf-agent, and its Linux targets
	// only have their neighbour tables read.
	if arches := agentbin.Available(); len(arches) > 0 {
		logx.Infof("SSH collection: nf-agent built in for %s", strings.Join(arches, ", "))
	} else {
		logx.Warnf("SSH collection: this executable holds no nf-agent (built without make agents); Linux targets only have their neighbour tables read")
	}
	collector := collect.New(sshTargets, sc, collect.Options{
		ARPRate: run.ARPRate,
		Exclude: func() []string { return strings.Split(store.Get().ScanExclude, "\n") },
		Active:  sc.IsActive,
	})
	// Conflicts off our link are checked by the SSH targets that see them.
	sc.SetSSHSameHost(collector)
	sc.SetMaxLearnedSubnets(run.LearnedSubnets)
	go collector.Run(context.Background())

	if run.AutoScan {
		logx.Infof("Auto scan starting...")
		sc.Start()
	}

	// Try to open browser
	scheme := "http"
	if run.HTTPS.Enabled {
		scheme = "https"
	}
	addr := fmt.Sprintf("%s://localhost:%d", scheme, run.Port)
	go func() {
		time.Sleep(500 * time.Millisecond)
		openBrowser(addr)
	}()

	if run.HTTPS.Enabled {
		logx.Infof("Web server starting: %s (http:// on the same port redirects to it)", addr)
	} else {
		logx.Infof("Web server starting: %s", addr)
	}
	if err := server.StartWebServer(server.Config{
		Port:     run.Port,
		Scanner:  sc,
		Alerts:   alertMgr,
		Auth:     authMgr,
		Iface:    iface.Name,
		Version:  version,
		Settings: store,
		Running:  run,
		Locked:   locked,
		TLS:      certs,
		Update:   updates,

		SSHTargets: sshTargets,
		Collector:  collector,
	}); err != nil {
		fatalf("Web server failed: %v", err)
	}
}

// flagRange is a numeric command line flag and the setting whose range in
// settings.Ranges it must keep to.
type flagRange struct {
	flag, name string
	val        int
}

// checkFlagRanges returns an error naming the first flag out of its range.
func checkFlagRanges(flags []flagRange) error {
	for _, r := range flags {
		if rg := settings.Ranges[r.name]; r.val < rg.Min || r.val > rg.Max {
			return fmt.Errorf("-%s must be %d-%d (got %d)", r.flag, rg.Min, rg.Max, r.val)
		}
	}
	return nil
}

// configDirPath is ~/.config/net-finder, where the database (users,
// settings, alert rules, HTTPS certificate) and its key file are kept (the
// docker image mounts ./config there).
func configDirPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "net-finder"), nil
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		return
	}
	cmd.Start()
}

// coveredBy reports whether sn lies inside one of subnets.
func coveredBy(sn *net.IPNet, subnets []*net.IPNet) bool {
	ones, _ := sn.Mask.Size()
	for _, o := range subnets {
		if oo, _ := o.Mask.Size(); oo <= ones && o.Contains(sn.IP) {
			return true
		}
	}
	return false
}
