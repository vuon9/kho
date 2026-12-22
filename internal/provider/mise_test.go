package provider

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestMiseLatest(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
case "$1 $2" in
"outdated --json") echo '{"ruby":{"requested":"3.3","current":"3.3.1","latest":"3.3.9"}}' ;;
"latest ruby") echo 4.0.1 ;;
"latest node") echo 26.1.0 ;;
"latest go") echo 1.27.5 ;;
"latest zig") echo 0.16.0 ;;
"latest deno") echo 2.9.0 ;;
"latest java@temurin") echo temurin-25.0.2+10.0.LTS ;;
"latest broken")
	echo "mise WARN  attempt 1 failed" >&2
	echo "mise ERROR broken not found in mise tool registry" >&2
	echo "mise ERROR Version: 2026.12.15" >&2
	exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "mise"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		id   string
		in   Package
		want Package
	}{
		{
			"no config names it, so the newest release counts",
			Package{Name: "node", Version: "20.0.0"},
			Package{Name: "node", Version: "20.0.0", Latest: "26.1.0", Outdated: true},
		},
		{
			"a newer version inside the config's range is offered first",
			Package{Name: "ruby", Version: "3.3.1", Requested: "3.3"},
			Package{Name: "ruby", Version: "3.3.1", Requested: "3.3", Latest: "3.3.9", Outdated: true},
		},
		{
			"a config that holds the tool back is a pin",
			Package{Name: "zig", Version: "0.13.0", Requested: "0.13"},
			Package{Name: "zig", Version: "0.13.0", Requested: "0.13", Latest: "0.16.0", Outdated: true, Pinned: true},
		},
		{
			"the newest release is not outdated",
			Package{Name: "go", Version: "1.27.5", Requested: "1.27"},
			Package{Name: "go", Version: "1.27.5", Requested: "1.27", Latest: "1.27.5"},
		},
		{
			"a pre-release past the newest release is not outdated",
			Package{Name: "deno", Version: "2.10.0-rc.1"},
			Package{Name: "deno", Version: "2.10.0-rc.1", Latest: "2.9.0"},
		},
		{
			"another vendor's build is compared with its own line",
			Package{Name: "java", Version: "temurin-21.0.4+7.LTS"},
			Package{Name: "java", Version: "temurin-21.0.4+7.LTS", Latest: "temurin-25.0.2+10.0.LTS", Outdated: true},
		},
		{
			"a failed lookup says why in one line",
			Package{Name: "broken", Version: "1.0.0"},
			Package{Name: "broken", Version: "1.0.0", Note: "latest unknown: broken not found in mise tool registry"},
		},
		{
			"a branch has no newest version",
			Package{Name: "neovim", Version: "nightly"},
			Package{Name: "neovim", Version: "nightly", Note: "latest unknown: nightly is not a version number"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := Mise{}.Latest(context.Background(), []Package{tt.in})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, []Package{tt.want}) {
				t.Errorf("got  %+v\nwant %+v", got[0], tt.want)
			}
		})
	}
}
