// Package ifclass tells a network interface that only leads to places
// inside this host from one that leads out of it, by what /sys/class/net
// shows. It uses the standard library only, so nf-agent stays small.
package ifclass

import (
	"os"
	"path/filepath"
	"strings"
)

// Root is where Linux shows the network interfaces.
const Root = "/sys/class/net"

// Internal reports whether the interface named name, as the tree at root
// (normally Root) shows it, only leads to places inside this host: a Linux
// bridge with no port, or with no port that leads out (only veth, tap,
// dummy, vxlan and the like). A docker bridge, a libvirt NAT bridge and a
// Kubernetes cni0 are such bridges. Any other interface, including one
// whose kind is not known here (an Open vSwitch bridge, wireguard, a veth
// or tap outside a bridge), is not internal. reason says why for a log;
// it is "" when the answer is false.
func Internal(root, name string) (bool, string) {
	dir := filepath.Join(root, name)
	if !exists(filepath.Join(dir, "bridge")) {
		return false, ""
	}
	if reachesOut(root, name, map[string]bool{}) {
		return false, ""
	}
	ports, err := list(filepath.Join(dir, "brif"))
	if err != nil {
		return false, ""
	}
	if len(ports) == 0 {
		return true, "a bridge with no port"
	}
	return true, "a bridge whose ports (" + strings.Join(ports, ", ") + ") do not lead out of the host"
}

// reachesOut reports whether the interface named name leads out of the
// host: it is a device of its own (a physical or virtio NIC), or a bond, a
// VLAN, a macvlan or a bridge over one that is. What cannot be read counts
// as leading out, so that an interface is only left out on what sysfs
// shows. seen stops a loop.
func reachesOut(root, name string, seen map[string]bool) bool {
	if name == "" || seen[name] {
		return false
	}
	seen[name] = true
	dir := filepath.Join(root, name)
	if exists(filepath.Join(dir, "device")) {
		return true
	}
	if b, err := os.ReadFile(filepath.Join(dir, "bonding", "slaves")); err == nil {
		for _, s := range strings.Fields(string(b)) {
			if reachesOut(root, s, seen) {
				return true
			}
		}
	} else if !os.IsNotExist(err) {
		return true
	}
	entries, err := list(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if low, ok := strings.CutPrefix(e, "lower_"); ok && reachesOut(root, low, seen) {
			return true
		}
	}
	if exists(filepath.Join(dir, "bridge")) {
		ports, err := list(filepath.Join(dir, "brif"))
		if err != nil {
			return true
		}
		for _, p := range ports {
			if reachesOut(root, p, seen) {
				return true
			}
		}
	}
	return false
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// list is the names in the directory at path. A directory that is not
// there has none; any other error is returned.
func list(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out, nil
}
