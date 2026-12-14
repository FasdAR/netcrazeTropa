package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type Selection struct {
	ConfigPath string `json:"configPath"`
	RouterName string `json:"routerName"`
}

type StateFile struct{ Path string }

func (s StateFile) Load() (Selection, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return Selection{}, errors.New("no active router: run init <config.yaml> --router <name>")
	}
	if err != nil {
		return Selection{}, err
	}
	var selected Selection
	if err := json.Unmarshal(data, &selected); err != nil || !selected.valid() {
		return Selection{}, fmt.Errorf("invalid selection file %q: run init again", s.Path)
	}
	return selected, nil
}

func (s Selection) valid() bool {
	return filepath.IsAbs(s.ConfigPath) && identifier.MatchString(s.RouterName)
}

func (s StateFile) Save(selected Selection) error {
	if !selected.valid() {
		return errors.New("invalid router selection")
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".selection-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	writeErr := json.NewEncoder(f).Encode(selected)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.Path)
}
