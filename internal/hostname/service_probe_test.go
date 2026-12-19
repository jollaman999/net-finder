package hostname

import (
	"fmt"
	"slices"
	"strconv"
	"testing"
)

// fakeProbePorts makes every probed port a web server named after its port,
// a TLS one whose certificate gives "cert-<port>" for the ports in tls, and
// returns the ports probed, in order.
func fakeProbePorts(t *testing.T, tls ...int) *[]int {
	t.Helper()
	var probed []int
	old := probePortFn
	probePortFn = func(ip string, p int, hs *hostServices) {
		probed = append(probed, p)
		r := webProbeResult{port: strconv.Itoa(p), title: fmt.Sprintf("web%d", p)}
		if slices.Contains(tls, p) {
			r.isTLS = true
			hs.https = append(hs.https, r)
			hs.certName(fmt.Sprintf("cert-%d", p))
			return
		}
		hs.http = append(hs.http, r)
	}
	t.Cleanup(func() { probePortFn = old })
	return &probed
}

func splitTop(open []int) (top, rest []int) {
	for _, p := range open {
		if slices.Contains(topPorts, p) {
			top = append(top, p)
		} else {
			rest = append(rest, p)
		}
	}
	return top, rest
}

// Probing a host's common ports first and the rest later finds the same
// note and certificate name as probing them all at once, and probes the
// same ports, each once.
func TestServiceProbeInStepsMatchesAllAtOnce(t *testing.T) {
	var many []int
	for p := 1; p <= 400; p++ {
		many = append(many, p)
	}
	for _, tc := range []struct {
		name string
		open []int
		tls  []int
	}{
		{"lower name on a later port", []int{80, 4433, 8443, 31337}, []int{4433, 8443}},
		{"lower name on a common port", []int{443, 4433, 9444}, []int{443, 4433, 9444}},
		{"name only on a later port", []int{22, 80, 9444}, []int{9444}},
		{"no later ports", []int{22, 443}, []int{443}},
		{"no common ports", []int{31337, 40000}, []int{40000}},
		{"more than maxProbedPorts", many, []int{2, 389}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ip = "192.0.2.5"
			probed := fakeProbePorts(t, tc.tls...)
			wantNote, wantName := ProbeServices(ip, tc.open, nil)
			wantProbed := slices.Clone(*probed)
			*probed = nil

			top, rest := splitTop(tc.open)
			sp := NewServiceProbe(ip)
			sp.Probe(top, nil)
			note, name := sp.Probe(tc.open, nil)

			if note != wantNote || name != wantName {
				t.Errorf("in steps: note %q name %q, want %q %q", note, name, wantNote, wantName)
			}
			got := slices.Clone(*probed)
			slices.Sort(got)
			if !slices.Equal(got, wantProbed) {
				t.Errorf("in steps probed %v, want %v", got, wantProbed)
			}
			if len(rest) > 0 && len(rest) < maxProbedPorts && slices.Index(*probed, rest[0]) < len(top) {
				t.Errorf("probed %v: a later port before the common ones", *probed)
			}
		})
	}
}

// A port given again is not probed again.
func TestServiceProbeSkipsProbedPorts(t *testing.T) {
	probed := fakeProbePorts(t, 443)
	sp := NewServiceProbe("192.0.2.6")
	sp.Probe([]int{80, 443}, nil)
	note, name := sp.Probe([]int{443, 80, 31337}, nil)
	if want := []int{80, 443, 31337}; !slices.Equal(*probed, want) {
		t.Errorf("probed %v, want %v", *probed, want)
	}
	if want := "HTTP\tweb80 (80), web31337 (31337)\nHTTPS\tweb443 (443)"; note != want || name != "cert-443" {
		t.Errorf("note %q name %q, want %q %q", note, name, want, "cert-443")
	}
}
