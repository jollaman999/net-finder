package collect

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/netutil"
	"net-finder/internal/sshconn"
	"net-finder/internal/sshtarget"
)

// lookupHost finds the addresses of a host name here; tests replace it.
var lookupHost = net.DefaultResolver.LookupHost

// excludedError stops a connection before it reaches a hop on the scan
// exclusion list.
type excludedError struct{ why string }

func (e *excludedError) Error() string { return e.why }

// unresolvedError is a host name whose addresses could not be found, so
// whether it is on the exclusion list is not known.
type unresolvedError struct{ host string }

func (e *unresolvedError) Error() string {
	return "could not find the address of " + clip(e.host, 100) + ", so the exclusion list cannot be checked; not connected to"
}

// hopChecker checks each hop of a route just before it is reached
// (sshconn.DialWith): it finds the addresses of the hop's host where the
// connection to it is made, and stops the connection when one of them is on
// the exclusion list. addrs holds what it found, by hop.
type hopChecker struct {
	ctx     context.Context
	hops    []sshtarget.Hop
	addrs   [][]string
	timeout time.Duration
}

func newHopChecker(ctx context.Context, hops []sshtarget.Hop, timeout time.Duration) *hopChecker {
	return &hopChecker{ctx: ctx, hops: hops, addrs: make([][]string, len(hops)), timeout: timeout}
}

func (h *hopChecker) before(i int, through *ssh.Client) error {
	addrs, err := h.lookup(hostOf(h.hops[i].Addr), through)
	if err != nil {
		return err
	}
	h.addrs[i] = addrs
	if why := excludedHop(h.hops, h.addrs); why != "" {
		return &excludedError{why: why}
	}
	return nil
}

// lookup finds the addresses of host. The first hop is connected to from
// here and every later one from the hop before it, which looks its name up
// in its own DNS: there it is asked with getent, and here only when that
// gives nothing.
func (h *hopChecker) lookup(host string, through *ssh.Client) ([]string, error) {
	if _, err := netip.ParseAddr(host); err == nil {
		return []string{host}, nil
	}
	if through != nil {
		out, err := sshconn.Output(through, "getent ahosts "+sshconn.Quote(host), h.timeout)
		if addrs := parseGetent(string(out)); err == nil && len(addrs) > 0 {
			return addrs, nil
		}
	}
	ctx, cancel := context.WithTimeout(h.ctx, h.timeout)
	defer cancel()
	addrs, err := lookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, &unresolvedError{host: host}
	}
	return addrs, nil
}

// parseGetent reads what `getent ahosts` prints, "<address> STREAM <name>"
// and the like a line, and returns each address once.
func parseGetent(out string) []string {
	var addrs []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		if s := a.Unmap().String(); !slices.Contains(addrs, s) {
			addrs = append(addrs, s)
		}
	}
	return addrs
}

func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// excludedHop says which hop of hops is on the scan exclusion list, by any
// of its addresses in addrs, or "" when none is. A hop whose addresses are
// not known yet is skipped.
func excludedHop(hops []sshtarget.Hop, addrs [][]string) string {
	for i, h := range hops {
		if i >= len(addrs) {
			break
		}
		for _, a := range addrs[i] {
			if !netutil.ExcludedString(a) {
				continue
			}
			where := a
			if host := hostOf(h.Addr); !strings.EqualFold(host, a) {
				where = host + " (" + a + ")"
			}
			if i == len(hops)-1 {
				return where + " is on the scan exclusion list; not connected to"
			}
			return "jump host " + h.Name + " (" + where + ") is on the scan exclusion list; not connected to"
		}
	}
	return ""
}
