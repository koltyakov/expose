package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/koltyakov/expose/internal/client/settings"
	"github.com/koltyakov/expose/internal/termui"
)

func TestProfileList(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	checkOutput := func(test string, flags []string, want string) {
		t.Run(test, func(t *testing.T) {
			stdout, _ := captureIncrementalOutput(t)
			args := append([]string{"profile", "list"}, flags...)
			if code := Run(args); code != 0 {
				t.Fatalf("%v returned %d", args, code)
			}
			got, err := os.ReadFile(stdout.Name())
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
	checkOutput("empty table", nil, "\n  Your profiles\n\n  No saved profiles.\n  Run expose login to add one.\n\n")
	checkOutput("empty JSON", []string{"--json"}, "[]\n")
	for _, name := range []string{"work", "default", "lab"} {
		creds := settings.Credentials{ServerURL: "https://user:password@" + name + ".test/base?token=secret", APIKey: "private-key"}
		if err := settings.SaveProfile(name, creds); err != nil {
			t.Fatal(err)
		}
	}
	checkOutput("table", nil, "\n  Your profiles\n  3 saved profiles\n\n  PROFILE  SERVER\n  "+strings.Repeat("─", 34)+"\n  default  https://default.test/base\n  lab      https://lab.test/base\n  work     https://work.test/base\n\n")
	wantJSON := `[{"profile":"default","server":"https://default.test/base"},{"profile":"lab","server":"https://lab.test/base"},{"profile":"work","server":"https://work.test/base"}]`
	checkOutput("JSON", []string{"--json"}, wantJSON+"\n")
	t.Run("help", func(t *testing.T) {
		_, stderr := captureIncrementalOutput(t)
		if code := Run([]string{"profile", "list", "--help"}); code != 0 {
			t.Fatalf("help returned %d", code)
		}
		help, err := os.ReadFile(stderr.Name())
		if err != nil || !strings.Contains(string(help), "Usage: expose profile list [--json]") {
			t.Fatalf("help = %q, error = %v", help, err)
		}
	})
	if code := Run([]string{"profile", "list", "unexpected"}); code != 2 {
		t.Fatalf("profile list with unexpected argument returned %d", code)
	}
	if code := Run([]string{"server", "list"}); code != 2 {
		t.Fatalf("unsupported server list returned %d", code)
	}
}

func TestProfileListTerminalStyle(t *testing.T) {
	var out strings.Builder
	profiles := []savedServer{{Profile: "work", Server: "https://work.example.com"}}
	if err := writeProfileList(&out, profiles, true, 25); err != nil {
		t.Fatal(err)
	}
	style := termui.Styler{Color: true}
	for _, want := range []string{
		style.Style(termui.Bold, "Your profiles"),
		style.Style(termui.Dim, "1 saved profile"),
		style.Style(termui.Cyan, "work"),
		style.Style(termui.Dim, "https://wor..."),
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
}
