// nf-agent is the collector net-finder runs on a Linux SSH target. net-finder
// writes it to /tmp, runs it and talks to it over standard input and output
// (internal/agentproto). It removes its own file as soon as it starts, and
// ends when its standard input closes.
//
// Without root it reads the kernel's neighbour tables. With root it also
// listens on the wire for ARP, IPv6 neighbour discovery, DHCP requests and
// the name announcements and answers of mDNS, NetBIOS and LLMNR, and, when
// the Config asks, sweeps its own subnets with ARP requests and asks the
// hosts it finds for their names.
package main

import (
	"bytes"
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"net-finder/internal/agentproto"
)

func main() {
	removeErr := removeSelf()
	out := newEmitter(os.Stdout)
	a := newAgent(out, os.Geteuid() == 0)
	out.send(agentproto.Event{Type: agentproto.TypeHello, Hello: &agentproto.Hello{
		Version: agentproto.Version,
		Arch:    runtime.GOARCH,
		Root:    a.root,
		Kernel:  kernelRelease(),
		// Without root a same-host request is answered "unknown" at once.
		SameHost: true,
	}})
	if removeErr != nil {
		out.errorf("removing the program file: %v", removeErr)
	}
	a.run(os.Stdin)
	out.finish()
}

// removeSelf removes the program's own file. Linux keeps running a program
// whose file is gone, and the file is then not left behind in /tmp however
// the program ends.
func removeSelf() error {
	p, err := os.Executable()
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return string(bytes.TrimRight(u.Release[:], "\x00"))
}
