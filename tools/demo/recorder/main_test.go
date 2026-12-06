package main

import (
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
