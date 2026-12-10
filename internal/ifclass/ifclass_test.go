package ifclass

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeSys builds a /sys/class/net look-alike under a temporary folder.
type fakeSys struct {
	t    *testing.T
	root string
}

func newFakeSys(t *testing.T) *fakeSys {
	return &fakeSys{t: t, root: t.TempDir()}
}

func (f *fakeSys) mkdir(parts ...string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Join(append([]string{f.root}, parts...)...), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

// nic is an interface with a device of its own.
func (f *fakeSys) nic(name string) { f.mkdir(name, "device") }

// plain is an interface with no device, as veth, tap, dummy and vxlan are.
func (f *fakeSys) plain(name string) { f.mkdir(name) }

func (f *fakeSys) tap(name string) {
	f.plain(name)
	f.write(name+"/tun_flags", "0x1002\n")
}

func (f *fakeSys) bridge(name string, ports ...string) {
	f.mkdir(name, "bridge")
	f.mkdir(name, "brif")
	for _, p := range ports {
		f.mkdir(name, "brif", p)
	}
}

func (f *fakeSys) bond(name string, slaves string) {
	f.mkdir(name, "bonding")
	f.write(name+"/bonding/slaves", slaves+"\n")
}

// upper is a VLAN or macvlan over lower.
func (f *fakeSys) upper(name, lower string) { f.mkdir(name, "lower_"+lower) }

func (f *fakeSys) write(rel, text string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, rel), []byte(text), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func TestInternal(t *testing.T) {
	f := newFakeSys(t)
	f.nic("eth0")
	f.nic("eth1")
	f.nic("eth2")
	f.bond("bond0", "eth1 eth2")
	f.upper("eth0.10", "eth0")
	f.plain("veth1")
	f.plain("veth2")
	f.plain("veth3")
	f.upper("veth1.20", "veth1")
	f.tap("tap0")
	f.tap("vnet0")
	f.plain("ovs-system")
	f.plain("wg0")

	f.bridge("br0", "eth0", "veth2")         // a physical port and a container
	f.bridge("br-bond", "bond0")             // over a bond
	f.bridge("br-vlan", "eth0.10")           // over a VLAN of a NIC
	f.bridge("docker0", "veth3")             // containers only
	f.bridge("virbr0", "vnet0")              // a libvirt NAT bridge with a VM tap
	f.bridge("br-vveth", "veth1.20", "tap0") // a VLAN over a veth and a tap
	f.bridge("cni0")                         // no port yet
	f.bridge("br-loop1", "br-loop2")         // two bridges that name each other
	f.bridge("br-loop2", "br-loop1")
	f.bond("bond-loop", "bond-loop") // a bond that names itself
	f.bridge("br-bondloop", "bond-loop")

	for _, c := range []struct {
		name string
		want bool
	}{
		{"eth0", false},       // a NIC
		{"bond0", false},      // a bond over NICs
		{"eth0.10", false},    // a VLAN over a NIC
		{"veth1.20", false},   // a VLAN over a veth, outside a bridge: not known
		{"veth1", false},      // a veth outside a bridge: not known
		{"tap0", false},       // a tap outside a bridge: not known
		{"ovs-system", false}, // not known
		{"wg0", false},        // not known
		{"missing", false},    // not there at all
		{"br0", false},        // a NIC among the ports
		{"br-bond", false},    // a bond over NICs
		{"br-vlan", false},    // a VLAN over a NIC
		{"docker0", true},     // veth ports only
		{"virbr0", true},      // a tap port only
		{"br-vveth", true},    // a VLAN over a veth and a tap
		{"cni0", true},        // no port
		{"br-loop1", true},    // a loop with nothing that leads out
		{"br-bondloop", true}, // a bond loop with nothing that leads out
	} {
		got, why := Internal(f.root, c.name)
		if got != c.want {
			t.Errorf("Internal(%s) = %v (%q), want %v", c.name, got, why, c.want)
		}
		if got && why == "" || !got && why != "" {
			t.Errorf("Internal(%s) = %v with reason %q", c.name, got, why)
		}
	}
}

// A bridge in a loop still leads out when a NIC hangs off the loop.
func TestInternalLoopWithNIC(t *testing.T) {
	f := newFakeSys(t)
	f.nic("eth0")
	f.bridge("br-a", "br-b")
	f.bridge("br-b", "br-a", "eth0")
	if got, why := Internal(f.root, "br-a"); got {
		t.Fatalf("br-a internal: %s", why)
	}
}

func TestInternalReason(t *testing.T) {
	f := newFakeSys(t)
	f.plain("veth3")
	f.bridge("docker0", "veth3")
	f.bridge("cni0")
	if _, why := Internal(f.root, "docker0"); why != "a bridge whose ports (veth3) do not lead out of the host" {
		t.Fatalf("docker0 reason %q", why)
	}
	if _, why := Internal(f.root, "cni0"); why != "a bridge with no port" {
		t.Fatalf("cni0 reason %q", why)
	}
}

// What cannot be read counts as leading out: a bridge whose port list or a
// port of which cannot be read is not left out.
func TestInternalUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory with no permissions")
	}
	f := newFakeSys(t)
	f.nic("eth9")
	f.bridge("brx", "eth9")
	brif := filepath.Join(f.root, "brx", "brif")
	if err := os.Chmod(brif, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(brif, 0o755) })
	if in, why := Internal(f.root, "brx"); in {
		t.Fatalf("Internal(brx) with an unreadable port list = true (%s)", why)
	}

	f.plain("veth9")
	f.bridge("bry", "veth9")
	port := filepath.Join(f.root, "veth9")
	if err := os.Chmod(port, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(port, 0o755) })
	if in, why := Internal(f.root, "bry"); in {
		t.Fatalf("Internal(bry) with an unreadable port = true (%s)", why)
	}
}
