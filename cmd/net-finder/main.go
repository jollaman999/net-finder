package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/hostname"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
	"net-finder/internal/scanner"
	"net-finder/internal/server"
)

var version string

func main() {
	ifaceName := flag.String("i", "", "network interface (auto-detect if not specified)")
	subnetStr := flag.String("s", "", "subnets to scan (comma-separated, e.g. 192.168.1.0/24,10.0.0.0/24)")
	port := flag.Int("p", 9090, "web server port")
	autoScan := flag.Bool("auto", true, "auto scan on start")
	ipModeStr := flag.String("mode", "both", "IP version: ipv4, ipv6, both")
	arpRate := flag.Int("arp-rate", 10, "max ARP packets/sec (keep low to avoid Dynamic ARP Inspection)")
	probeRate := flag.Int("probe-rate", 100, "max routed L3 liveness probes per sec")
	portScanRate := flag.Int("portscan-rate", 500, "ceiling for the adaptive connect-scan rate in conns/sec (fallback service scan)")
	synRate := flag.Int("syn-rate", 20000, "SYN-scan send rate in packets/sec (full 1-65535 sweep)")
	resetPassword := flag.Bool("reset-password", false, "remove the web UI account, write a new initial password file and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Net Finder\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n  sudo %s [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  sudo %s -i eth0 -s 192.168.1.0/24\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -p 9090\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -auto=false\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -mode ipv6\n", os.Args[0])
	}

	flag.Parse()

	if os.Getuid() != 0 {
		fmt.Fprintf(os.Stderr, "This program requires root privileges. Please run with sudo.\n")
		os.Exit(1)
	}

	// A rate of 0 or less used to mean "no limit" in the limiter, so a typo
	// like -syn-rate 0 sent as fast as the NIC allows.
	for _, r := range []struct {
		name string
		val  int
	}{{"arp-rate", *arpRate}, {"probe-rate", *probeRate}, {"portscan-rate", *portScanRate}, {"syn-rate", *synRate}} {
		if r.val <= 0 {
			fmt.Fprintf(os.Stderr, "-%s must be at least 1 (got %d)\n", r.name, r.val)
			os.Exit(2)
		}
	}

	configDir, err := configDirPath()
	if err != nil {
		log.Fatalf("Config directory: %v", err)
	}
	if *resetPassword {
		p, err := auth.ResetPassword(configDir)
		if err != nil {
			log.Fatalf("Reset password: %v", err)
		}
		fmt.Printf("The web UI account is removed. Restart net-finder, then log in with the password in %s\n"+
			"(leave the username empty) and choose a new username and password.\n", p)
		return
	}
	authMgr, initialPassPath, err := auth.New(configDir)
	if err != nil {
		log.Fatalf("Web UI account: %v", err)
	}
	if initialPassPath != "" {
		log.Printf("No web UI account yet: log in with the password in %s (leave the username empty) to set one up", initialPassPath)
	}

	mode := models.ParseIPMode(*ipModeStr)

	// Global send-rate caps so the scanner can never burst hard enough to trip
	// switch storm-control or Dynamic ARP Inspection.
	netutil.SetARPRate(*arpRate)
	netutil.SetProbeRate(*probeRate)
	// Port scan starts conservatively and adapts up/down within [50, ceiling]
	// based on responsive-port latency.
	portScanStart := 200
	if *portScanRate < portScanStart {
		portScanStart = *portScanRate
	}
	netutil.EnablePortScanAdaptive(50, *portScanRate, portScanStart)
	netutil.SetSYNScanRate(*synRate)

	// The exemption below is keyed on the scan's source port alone, so pick one
	// nothing else on the host can be using and hold it for the run.
	if port, err := netutil.PickScanSrcPort(protocol.SYNScanSrcPort()); err != nil {
		log.Printf("Could not reserve a SYN scan source port (%v); staying on %d", err, protocol.SYNScanSrcPort())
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
		log.Printf("Received %v, shutting down", sig)
		os.Exit(0)
	}()
	// fatalf is log.Fatalf for after the table is in place: os.Exit skips
	// deferred cleanup, so remove the table first.
	fatalf := func(format string, args ...any) {
		netutil.RemoveScanNotrack()
		log.Fatalf(format, args...)
	}

	// The SYN scan sends through a raw socket, so without this conntrack
	// allocates an entry per probe and a full sweep fills the table, at which
	// point the kernel drops packets belonging to everything else on the box.
	// Only the scan's own port is exempted; the rest stays tracked.
	if err := netutil.InstallScanNotrack(protocol.SYNScanSrcPort()); err != nil {
		log.Printf("SYN scan is not exempt from conntrack (%v)", err)
		if limit, why := netutil.ConntrackSafeSYNRate(); limit > 0 && limit < *synRate {
			log.Printf("Lowering -syn-rate from %d to %d so the sweep cannot fill the conntrack table (%s)", *synRate, limit, why)
			netutil.SetSYNScanRate(limit)
		}
	}

	// Get network interface
	iface, err := netutil.GetInterfaceForMode(*ifaceName, mode)
	if err != nil {
		fatalf("Failed to detect interface: %v", err)
	}

	// Link-local IPv6 targets can only be dialled with an interface zone.
	hostname.SetScanZone(iface.Name)

	var localIP net.IP
	var localMAC net.HardwareAddr
	var subnets []*net.IPNet

	// IPv4 init (if mode != IPv6)
	if mode != models.IPModeIPv6 {
		localIP, localMAC, err = netutil.GetInterfaceAddr(iface)
		if err != nil {
			if mode == models.IPModeIPv4 {
				fatalf("Failed to get interface address: %v", err)
			}
			log.Printf("No IPv4 address (proceeding with IPv6 only): %v", err)
		} else {
			if *subnetStr != "" {
				subnets = netutil.ParseSubnets(*subnetStr, iface)
			} else {
				subnets = netutil.ParseSubnets("", iface)
				discovered, err := protocol.DiscoverSubnets(iface, 5*time.Second)
				if err == nil {
					seen := make(map[string]bool)
					for _, s := range subnets {
						seen[s.String()] = true
					}
					for _, s := range discovered {
						if !seen[s.String()] {
							seen[s.String()] = true
							subnets = append(subnets, s)
						}
					}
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
			log.Printf("No IPv6 address (proceeding with IPv4 only): %v", err)
		} else {
			localIPv6 = globalIP
			linkLocalIPv6 = llIP
			subnetsV6 = netutil.ParseSubnetsV6(*subnetStr, iface)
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

	log.Printf("Mode: %s", mode)
	log.Printf("Interface: %s (MAC: %s)", iface.Name, localMAC)
	if localIP != nil {
		log.Printf("IPv4: %s", localIP)
	}
	if localIPv6 != nil {
		log.Printf("IPv6: %s", localIPv6)
	}
	if linkLocalIPv6 != nil {
		log.Printf("IPv6 link-local: %s", linkLocalIPv6)
	}
	log.Printf("Subnets: %s", strings.Join(subnetStrs, ", "))

	// Initialize alert manager and scanner
	alertMgr := alert.NewAlertManager()
	sc := scanner.NewScanner(iface, localIP, localIPv6, linkLocalIPv6, localMAC, subnets, subnetsV6, mode, alertMgr)

	if *autoScan {
		log.Println("Auto scan starting...")
		sc.Start()
	}

	// Try to open browser
	addr := fmt.Sprintf("http://localhost:%d", *port)
	go func() {
		time.Sleep(500 * time.Millisecond)
		openBrowser(addr)
	}()

	log.Printf("Web server starting: %s", addr)
	if err := server.StartWebServer(*port, sc, alertMgr, authMgr, iface.Name, version); err != nil {
		fatalf("Web server failed: %v", err)
	}
}

// configDirPath is ~/.config/net-finder, where the alert rules and the web
// UI account are kept (the docker image mounts ./config there).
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
