package agentbin

import (
	"bytes"
	"debug/elf"
	"testing"
)

func TestArchFor(t *testing.T) {
	for m, exp := range map[string]string{
		"x86_64":     "amd64",
		"x86_64\n":   "amd64",
		"aarch64":    "arm64",
		"arm64":      "arm64",
		"armv7l":     "arm",
		"armv7":      "arm",
		"armv8l":     "arm",
		"armv6l":     "",
		"i686":       "",
		"mips":       "",
		"aarch64_be": "",
		"":           "",
	} {
		got, ok := ArchFor(m)
		if got != exp || ok != (exp != "") {
			t.Errorf("ArchFor(%q) = %q, %v; want %q", m, got, ok, exp)
		}
	}
}

// What For hands out is what Available says is held: a static Linux
// program for the machine asked about.
func TestForMatchesAvailable(t *testing.T) {
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64, "arm": elf.EM_ARM}
	uname := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "arm": "armv7l"}
	held := map[string]bool{}
	for _, a := range Available() {
		held[a] = true
	}
	t.Logf("held: %v", Available())
	for _, a := range Arches {
		data, arch, ok := For(uname[a])
		if ok != held[a] {
			t.Fatalf("%s: For ok=%v, Available has it=%v", a, ok, held[a])
		}
		if !ok {
			continue
		}
		if arch != a {
			t.Fatalf("%s: For says %s", a, arch)
		}
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		if f.Machine != machine[a] {
			t.Fatalf("%s: built for %v", a, f.Machine)
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP {
				t.Fatalf("%s: not static, asks for an interpreter", a)
			}
		}
	}
	if _, _, ok := For("mips"); ok {
		t.Fatal("For gave a program for mips")
	}
}
