package oui

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

const mal = `8C-1F-64   (hex)		IEEE Registration Authority
8C1F64     (base 16)		IEEE Registration Authority
				445 Hoes Lane

C8-5C-E2   (hex)		IEEE Registration Authority
C85CE2     (base 16)		IEEE Registration Authority

00-11-22   (hex)		Whole Prefix Inc.
001122     (base 16)		Whole Prefix Inc.
`

const mam = `C8-5C-E2   (hex)		Seven Ltd.
700000-7FFFFF     (base 16)		Seven Ltd.

C8-5C-E2   (hex)		Ten Ltd.
A00000-AFFFFF     (base 16)		Ten Ltd.
`

const mas = `8C-1F-64   (hex)		Small One
AFA000-AFAFFF     (base 16)		Small One

8C-1F-64   (hex)		Small Two
9B9000-9B9FFF     (base 16)		Small Two
`

// The companies sharing a prefix are told apart by the block; the last one
// in the list used to be shown for all of them.
func TestBlocksOfASharedPrefix(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cache := filepath.Join(home, ".cache", "net-finder")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"oui.txt": mal, "mam.txt": mam, "oui36.txt": mas} {
		if err := os.WriteFile(filepath.Join(cache, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	db, err := LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	check := func(mac, want string) {
		t.Helper()
		m, err := net.ParseMAC(mac)
		if err != nil {
			t.Fatal(err)
		}
		if v, final := db.LookupCached(m); v != want || !final {
			t.Errorf("%s: %q (final %v), want %q", mac, v, final, want)
		}
	}
	check("c8:5c:e2:71:00:01", "Seven Ltd.")
	check("c8:5c:e2:af:00:01", "Ten Ltd.")
	check("8c:1f:64:af:a0:01", "Small One")
	check("8c:1f:64:9b:9f:01", "Small Two")
	check("00:11:22:33:44:55", "Whole Prefix Inc.")
	// A block no list names, which no online lookup by prefix can tell.
	check("c8:5c:e2:11:00:01", "Unknown")

	// A prefix named in custom-oui.conf is that vendor's as a whole.
	conf := filepath.Join(home, ".config", "net-finder", "custom-oui.conf")
	if err := os.WriteFile(conf, []byte("C8:5C:E2\tMine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if db, err = LoadOUI(); err != nil {
		t.Fatal(err)
	}
	check("c8:5c:e2:71:00:01", "Mine")
}
