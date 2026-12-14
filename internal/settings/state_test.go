package settings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestStateRoundTripOmitsCredentials(t *testing.T) {
	state := StateFile{Path: filepath.Join(t.TempDir(), "state", "selection.json")}
	selection := Selection{ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), RouterName: "home"}
	if err := state.Save(selection); err != nil {
		t.Fatal(err)
	}
	got, err := state.Load()
	if err != nil || got != selection {
		t.Fatalf("load = %+v, %v", got, err)
	}
	data, err := os.ReadFile(state.Path)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]string
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys["configPath"] != selection.ConfigPath || keys["routerName"] != "home" {
		t.Fatalf("unexpected saved keys: %v", keys)
	}
	info, err := os.Stat(state.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatal("selection is readable by other users")
	}
}
