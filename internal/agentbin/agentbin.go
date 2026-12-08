// Package agentbin holds nf-agent, the collector net-finder runs on Linux
// SSH targets, built for each architecture it goes to.
//
// The programs are built into bin/ by `make agents` (which `make build`,
// `make release` and the Dockerfile run first) and embedded from there. They
// are not in git: a plain `go build` with none built gives a net-finder that
// has none, and For reports false.
package agentbin

import (
	"embed"
	"strings"
)

//go:embed bin
var files embed.FS

// Arches are the architectures nf-agent is built for, in GOARCH terms
// (arm is GOARM=7).
var Arches = []string{"amd64", "arm64", "arm"}

// FileName is the name nf-agent for arch has in bin/.
func FileName(arch string) string { return "nf-agent-linux-" + arch }

// ArchFor is the architecture the nf-agent for a machine that says unameM
// to `uname -m` is built for, or false when there is none.
func ArchFor(unameM string) (string, bool) {
	m := strings.TrimSpace(unameM)
	switch {
	case m == "x86_64":
		return "amd64", true
	case m == "aarch64" || m == "arm64":
		return "arm64", true
	case strings.HasPrefix(m, "armv7") || m == "armv8l":
		return "arm", true
	}
	return "", false
}

// For is the nf-agent program for a machine that says unameM to
// `uname -m`, and its architecture. It is false when the machine is one
// nf-agent is not built for, or when this net-finder was built without it.
func For(unameM string) (data []byte, arch string, ok bool) {
	arch, ok = ArchFor(unameM)
	if !ok {
		return nil, "", false
	}
	data, err := files.ReadFile("bin/" + FileName(arch))
	if err != nil || len(data) == 0 {
		return nil, arch, false
	}
	return data, arch, true
}

// Available lists the architectures this net-finder holds nf-agent for.
func Available() []string {
	var out []string
	for _, a := range Arches {
		if data, err := files.ReadFile("bin/" + FileName(a)); err == nil && len(data) > 0 {
			out = append(out, a)
		}
	}
	return out
}
