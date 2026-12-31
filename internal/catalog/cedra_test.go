package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/FasdAR/cedra"
	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

func writeSnapshots(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fixtures := map[string]string{
		"iplist.json": `{"discord.com":{"name":"discord.com","group":"discord","domains":["discord.com","WWW.X.AI.","x.ai","bbc","_domainkey.youtube.com"],"cidr4":["192.0.2.0/24"],"cidr6":["2001:db8::/32"]}}`,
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
	got, err := c.Lookup([]string{"discord", "missing"}, app.Domain, settings.SourceAll)
	if err != nil || len(got) != 2 || got[0].Service != "discord" ||
		!slices.Equal(got[0].Values, []string{"discord.com", "discord.gg", "x.ai"}) ||
		got[1].Service != "missing" || len(got[1].Values) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestLookupSources(t *testing.T) {
	for _, tc := range []struct {
		source settings.Source
		kind   app.Kind
		want   []string
	}{
		{settings.SourceIPList, app.Domain, []string{"discord.com", "x.ai"}},
		{settings.SourceV2Fly, app.Domain, []string{"discord.gg"}},
		{settings.SourceAll, app.Domain, []string{"discord.com", "discord.gg", "x.ai"}},
		{settings.SourceV2Fly, app.CIDR, nil},
	} {
		t.Run(string(tc.source)+"/"+string(tc.kind), func(t *testing.T) {
			dir := writeSnapshots(t)
			other := map[settings.Source]string{settings.SourceIPList: "v2fly.yml", settings.SourceV2Fly: "iplist.json"}
			if name := other[tc.source]; name != "" {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			c, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Lookup([]string{"discord"}, tc.kind, tc.source)
			if err != nil || len(got) != 1 || got[0].Service != "discord" || !slices.Equal(got[0].Values, tc.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestMissingSnapshotsRemainAnError(t *testing.T) {
	c, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lookup([]string{"discord"}, app.Domain, settings.SourceAll); !errors.Is(err, cedra.ErrSnapshotMissing) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCIDRCompatibility(t *testing.T) {
	c, err := Open(writeSnapshots(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Lookup([]string{"discord"}, app.CIDR, settings.SourceAll)
	if err != nil || len(got) != 1 || got[0].Service != "discord" || !slices.Equal(got[0].Values, []string{"192.0.2.0/24"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}
