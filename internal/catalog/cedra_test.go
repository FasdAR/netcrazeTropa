package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/FasdAR/cedra"
	"github.com/FasdAR/netcrazeTropa/internal/app"
)

func writeSnapshots(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fixtures := map[string]string{
		"iplist.json": `{"discord.com":{"name":"discord.com","group":"discord","domains":["discord.com"],"cidr4":["192.0.2.0/24"],"cidr6":["2001:db8::/32"]}}`,
		"v2fly.yml":   "lists:\n  - name: discord\n    length: 1\n    rules:\n      - 'domain:discord.gg'\n",
	}
	for name, data := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLookupUsesLocalSnapshots(t *testing.T) {
	c, err := Open(writeSnapshots(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Lookup("discord", app.Domain)
	if err != nil || !slices.Equal(got, []string{"discord.com", "discord.gg"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestMissingSnapshotsRemainAnError(t *testing.T) {
	c, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lookup("discord", app.Domain); !errors.Is(err, cedra.ErrSnapshotMissing) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCIDRCompatibility(t *testing.T) {
	c, err := Open(writeSnapshots(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Lookup("discord", app.CIDR)
	if err != nil || !slices.Equal(got, []string{"192.0.2.0/24"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}
