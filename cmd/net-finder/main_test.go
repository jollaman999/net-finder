package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCheckFlagRanges(t *testing.T) {
	for _, tc := range []struct {
		flags []flagRange
		want  string
	}{
		{[]flagRange{{"p", "port", 0}}, "-p must be 1-65535 (got 0)"},
		{[]flagRange{{"p", "port", -1}}, "-p must be 1-65535 (got -1)"},
		{[]flagRange{{"p", "port", 65536}}, "-p must be 1-65535 (got 65536)"},
		{[]flagRange{{"p", "port", 70000}}, "-p must be 1-65535 (got 70000)"},
		{[]flagRange{{"p", "port", 1}}, ""},
		{[]flagRange{{"p", "port", 19090}}, ""},
		{[]flagRange{{"p", "port", 65535}}, ""},
		{[]flagRange{{"p", "port", 19090}, {"syn-rate", "synRate", 0}}, "-syn-rate must be 1-"},
		{[]flagRange{{"p", "port", 0}, {"syn-rate", "synRate", 0}}, "-p must be 1-65535 (got 0)"},
		{[]flagRange{{"learned-subnets", "learnedSubnets", 0}}, "-learned-subnets must be 1-1024 (got 0)"},
		{[]flagRange{{"learned-subnets", "learnedSubnets", 1025}}, "-learned-subnets must be 1-1024 (got 1025)"},
		{[]flagRange{{"learned-subnets", "learnedSubnets", 1024}}, ""},
	} {
		err := checkFlagRanges(tc.flags)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if (tc.want == "") != (got == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("checkFlagRanges(%v) = %q, want %q", tc.flags, got, tc.want)
		}
	}
}

// TestMainRejectsPortFlag runs main in a child process with a bad -p. It has
// to end with the range error before the root check, so it ends the same way
// for any user and never starts the server.
func TestMainRejectsPortFlag(t *testing.T) {
	if p := os.Getenv("NF_TEST_MAIN_PORT"); p != "" {
		os.Args = []string{"net-finder", "-p", p}
		main()
		os.Exit(0)
	}
	for _, p := range []string{"0", "70000"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainRejectsPortFlag$")
		cmd.Env = append(os.Environ(), "NF_TEST_MAIN_PORT="+p)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("-p %s: err %v, want exit code 2; output:\n%s", p, err, out)
		}
		if want := "-p must be 1-65535 (got " + p + ")"; !strings.Contains(string(out), want) {
			t.Errorf("-p %s: output %q, want it to hold %q", p, out, want)
		}
	}
}
