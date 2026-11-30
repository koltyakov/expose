package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/koltyakov/expose/internal/client/settings"
	"github.com/koltyakov/expose/internal/termui"
)

type savedServer struct {
	Profile string `json:"profile"`
	Server  string `json:"server"`
}

func runProfile(args []string) int {
	if len(args) > 0 && args[0] == "list" {
		return runProfileList(args[1:], os.Stdout)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return runProfileList(args, os.Stdout)
	}
	fmt.Fprintln(os.Stderr, "Usage: expose profile list [--json]")
	return 2
}

func runProfileList(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("expose profile list", flag.ContinueOnError)
	jsonOutput := fs.Bool("json", false, "Print JSON")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(), "Usage: expose profile list [--json]\nList locally saved login profiles.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "profile list takes no positional arguments")
		return 2
	}
	names, err := settings.ProfileNames()
	if err != nil {
		fmt.Fprintln(os.Stderr, "profile list:", err)
		return 1
	}
	servers := make([]savedServer, 0, len(names))
	for _, name := range names {
		creds, warning, err := settings.LoadProfileChecked(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "profile list: profile %s: %v\n", name, err)
			return 1
		}
		if warning != "" {
			fmt.Fprintln(os.Stderr, warning)
		}
		server, err := url.Parse(creds.ServerURL)
		if err != nil || server.Opaque != "" {
			fmt.Fprintf(os.Stderr, "profile list: profile %s: invalid server URL\n", name)
			return 1
		}
		server.User, server.RawQuery, server.Fragment, server.ForceQuery = nil, "", "", false
		servers = append(servers, savedServer{Profile: name, Server: server.String()})
	}
	if *jsonOutput {
		err = json.NewEncoder(out).Encode(servers)
	} else {
		color, columns := listTerminalOptions(out)
		err = writeProfileList(out, servers, color, columns)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "profile list:", err)
		return 1
	}
	return 0
}

func writeProfileList(out io.Writer, servers []savedServer, color bool, columns int) error {
	style := termui.Styler{Color: color}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s\n", style.Style(termui.Bold, "Your profiles"))
	if len(servers) == 0 {
		fmt.Fprintf(&b, "\n  %s\n  Run %s to add one.\n\n", style.Style(termui.Dim, "No saved profiles."), style.Style(termui.Cyan, "expose login"))
	} else {
		summary := fmt.Sprintf("%d saved %s", len(servers), termui.Pluralize(len(servers), "profile"))
		fmt.Fprintf(&b, "  %s\n\n", style.Style(termui.Dim, summary))
		headings := []string{"PROFILE", "SERVER"}
		widths := []int{len(headings[0]), len(headings[1])}
		for _, server := range servers {
			widths[0] = max(widths[0], termui.VisibleRuneCount(server.Profile))
			widths[1] = max(widths[1], termui.VisibleRuneCount(server.Server))
		}
		if columns > 0 {
			// Leave room for both columns, the indent and the gap between them.
			widths[0] = min(widths[0], 28, max(1, columns-4-len("SERVER")))
			widths[1] = min(widths[1], max(1, columns-4-widths[0]))
		}
		writeListRow(&b, style, widths, headings, []string{termui.Dim, termui.Dim})
		fmt.Fprintf(&b, "  %s\n", style.Style(termui.Dim, strings.Repeat("─", widths[0]+2+widths[1])))
		for _, server := range servers {
			writeListRow(&b, style, widths, []string{server.Profile, server.Server}, []string{termui.Cyan, termui.Dim})
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(out, b.String())
	return err
}
