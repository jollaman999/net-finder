package main

import (
	"slices"
	"strings"
	"testing"
)

func TestPickScenes(t *testing.T) {
	chosen, err := pickScenes(" scan, dark ,")
	if err != nil {
		t.Fatal(err)
	}

	if len(chosen) != 2 || !chosen["scan"] || !chosen["dark"] {
		t.Errorf("picked %v, want scan and dark", chosen)
	}

	all, err := pickScenes("all")
	if err != nil {
		t.Fatal(err)
	}

	if len(all) != len(scenes) {
		t.Errorf("all picked %d scenes, want %d", len(all), len(scenes))
	}

	if _, err := pickScenes("scan,nope"); err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Errorf("an unknown scene gave %v", err)
	}

	if _, err := pickScenes(" , "); err == nil {
		t.Error("an empty list was accepted")
	}

	for _, name := range strings.Split(defaultScenes, ",") {
		if _, err := pickScenes(name); err != nil {
			t.Errorf("default scene %s: %v", name, err)
		}
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" 203.0.113.10, ,203.0.113.11 ,")
	want := []string{"203.0.113.10", "203.0.113.11"}

	if !slices.Equal(got, want) {
		t.Errorf("splitList gave %q, want %q", got, want)
	}

	if got := splitList(""); len(got) != 0 {
		t.Errorf("an empty list gave %q", got)
	}
}
