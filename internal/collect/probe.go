package collect

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/netdev"
	"net-finder/internal/sshconn"
	"net-finder/internal/sshtarget"
)

// TestResult is what one connection to a target found. State is "ok" or
// one of the states of a Status that tells why the test went no further.
type TestResult struct {
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
	// Kind is linux or netdev.
	Kind string `json:"kind,omitempty"`
	// OS is what `uname -sr` says on a Linux target.
	OS string `json:"os,omitempty"`
	// Vendor is "Linux" or the family of the network device, and Version
	// the version line the device printed.
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
	// Root is whether the account is root, Sudo whether it runs sudo
	// without a password.
	Root bool `json:"root"`
	Sudo bool `json:"sudo"`
	// Arch is what `uname -m` says, and Collector whether this net-finder
	// holds nf-agent for it.
	Arch      string `json:"arch,omitempty"`
	Collector bool   `json:"collector"`
	// Fingerprint is the host key waiting for approval when State is
	// waiting_host_key, and Hop the name of the target that presented it.
	Fingerprint string `json:"fingerprint,omitempty"`
	Hop         string `json:"hop,omitempty"`
}

// TestOK is the State of a test that got through.
const TestOK = "ok"

// Test connects to the target id once, finds out what it is and how far
// the account goes there, and disconnects. nf-agent is not copied over. A
// host key that is not approved is stored as waiting, as the collection
// does. The error is sshtarget.ErrNotFound for a target that does not exist;
// every other failure is told in the result.
func (m *Manager) Test(ctx context.Context, id uint) (TestResult, error) {
	t, err := m.store.Get(id)
	if err != nil {
		return TestResult{}, err
	}
	hops, err := m.store.Resolve(id)
	if err != nil {
		if errors.Is(err, sshtarget.ErrNotFound) {
			return TestResult{}, err
		}
		return TestResult{State: StateError, Message: clip(err.Error(), 200)}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, m.timing.test)
	defer cancel()

	c, res, ok := m.testDial(ctx, hops)
	if !ok {
		return res, nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()

	tm := m.timing
	kind, machine := t.Kind, ""
	if kind != sshtarget.KindNetdev {
		found, mach, err := detectKind(c, tm.command)
		switch {
		case err != nil:
			return TestResult{State: StateError, Message: err.Error()}, nil
		case found == sshtarget.KindLinux:
			kind, machine = found, mach
		case kind == sshtarget.KindLinux:
			return TestResult{State: StateError, Kind: kind, Message: "the command uname -sm did not say Linux"}, nil
		default:
			kind = sshtarget.KindNetdev
			_ = c.Close()
			if c, res, ok = m.testDial(ctx, hops); !ok {
				return res, nil
			}
			defer c.Close()
		}
	}
	if kind == sshtarget.KindLinux {
		return m.testLinux(c, machine), nil
	}
	return m.testNetdev(c), nil
}

// testDial connects for a test, and on a failure says why in the result.
func (m *Manager) testDial(ctx context.Context, hops []sshtarget.Hop) (*ssh.Client, TestResult, bool) {
	check := newHopChecker(ctx, hops, m.timing.resolve)
	c, err := sshconn.DialWith(ctx, route(hops), m.timing.dial, check.before)
	if err == nil {
		return c, TestResult{}, true
	}
	var (
		keyErr   *sshconn.HostKeyError
		authErr  *sshconn.AuthError
		exclErr  *excludedError
		unresErr *unresolvedError
	)
	switch {
	case errors.As(err, &exclErr):
		return nil, TestResult{State: StateExcluded, Message: exclErr.why}, false
	case errors.As(err, &unresErr):
		return nil, TestResult{State: StateError, Message: unresErr.Error()}, false
	case errors.As(err, &keyErr) && keyErr.Hop < len(hops):
		hop := hops[keyErr.Hop]
		res := TestResult{State: StateWaitingHostKey, Fingerprint: keyErr.Fingerprint, Hop: hop.Name,
			Message: fmt.Sprintf("the host key %s of %s waits for approval", keyErr.Fingerprint, hop.Name)}
		if keyErr.Mismatch {
			res.Message = fmt.Sprintf("%s presented the host key %s, which is not the approved one; it waits for approval", hop.Name, keyErr.Fingerprint)
		}
		if serr := m.store.SetPendingHostKey(hop.TargetID, keyErr.Presented); serr != nil {
			res.State, res.Message = StateError, "could not store the host key the server presented"
		}
		return nil, res, false
	case errors.As(err, &authErr):
		res := TestResult{State: StateAuthFailed, Message: authErr.Reason, Hop: authErr.Name}
		if authErr.Hop < len(hops)-1 {
			res.Message = fmt.Sprintf("jump host %s: %s", authErr.Name, authErr.Reason)
		}
		return nil, res, false
	}
	return nil, TestResult{State: StateError, Message: clip(err.Error(), 200)}, false
}

func (m *Manager) testLinux(c *ssh.Client, machine string) TestResult {
	tm := m.timing
	res := TestResult{State: TestOK, Kind: sshtarget.KindLinux, Vendor: "Linux"}
	if out, err := sshconn.Output(c, "uname -sr", tm.command); err == nil {
		res.OS = clip(string(out), 120)
	}
	if machine == "" {
		if out, err := sshconn.Output(c, "uname -m", tm.command); err == nil {
			machine = strings.TrimSpace(string(out))
		}
	}
	res.Arch = clip(machine, 32)
	if out, err := sshconn.Output(c, "id -u", tm.command); err == nil && strings.TrimSpace(string(out)) == "0" {
		res.Root = true
	} else if _, err := sshconn.Output(c, "sudo -n true", tm.command); err == nil {
		res.Sudo = true
	}
	_, _, res.Collector = m.agentFor(machine)
	return res
}

func (m *Manager) testNetdev(c *ssh.Client) TestResult {
	tm := m.timing
	res := TestResult{Kind: sshtarget.KindNetdev}
	sh, err := sshconn.Shell(c, tm.command)
	if err != nil {
		res.State, res.Message = StateError, "could not open a shell"
		return res
	}
	defer sh.Close()
	s, err := netdev.NewSession(sh, tm.command)
	if err != nil {
		res.State, res.Message = StateError, "no prompt came from the device"
		return res
	}
	v, version, err := netdev.Detect(s)
	if err != nil {
		res.State, res.Message = StateError, "the device did not answer while being identified"
		return res
	}
	if v == netdev.Unknown {
		res.State, res.Message = StateUnsupported, "unsupported device: "+clip(version, 120)
		return res
	}
	res.State, res.Vendor, res.Version = TestOK, string(v), clip(version, 120)
	return res
}
