package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/UbaidBinWaris/soc/internal/blocklist"
	"github.com/UbaidBinWaris/soc/internal/config"
	"github.com/UbaidBinWaris/soc/internal/inspect"
)

func (c client) inspect(args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return fmt.Errorf("say what to run, for example: soc inspect chromium")
	}
	if exe, err := exec.LookPath(args[0]); err == nil {
		if err := c.mayInspect(exe); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := inspect.Run(ctx, args, func(text string) { fmt.Fprintln(os.Stderr, "soc:", text) })
	if err != nil {
		return err
	}
	fmt.Println()
	return report([]*inspect.Session{s})
}

// mayInspect stops an inspection that would get around the user's own rules:
// the firewall sees the proxy's connections, not the program's.
func (c client) mayInspect(exe string) error {
	var rows []appRow
	if c.get(&rows, "Apps") != nil {
		return nil // the service is off, so there are no rules to get around
	}
	real, _ := filepath.EvalSymlinks(exe)
	for _, r := range rows {
		if (r.App == exe || r.App == real) && (r.Level == string(config.Blocked) || r.Level == string(config.Limited)) {
			return fmt.Errorf("%s is set to %q, and inspecting it would get around that. Change its level first", r.Name, r.Level)
		}
	}
	return nil
}

func shared(args []string) error {
	if len(args) > 1 {
		return need(args, 1)
	}
	app := strings.Join(args, "")
	all, err := inspect.Reports(app)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("nothing has been inspected yet. Try: soc inspect chromium")
	}
	byApp := map[string][]*inspect.Session{}
	var order []string
	for _, s := range all {
		if byApp[s.App] == nil {
			order = append(order, s.App)
		}
		byApp[s.App] = append(byApp[s.App], s)
	}
	for i, app := range order {
		if i > 0 {
			fmt.Println()
		}
		if err := report(byApp[app]); err != nil {
			return err
		}
	}
	return nil
}

// report prints what one program sent, over all the given sessions.
func report(sessions []*inspect.Session) error {
	hosts := inspect.Merge(sessions)
	lists := blocklist.New(filepath.Join(config.DataDir(), "lists"))
	if err := lists.LoadAll(); err != nil {
		return err
	}
	type line struct{ host, data, where, note string }
	var lines []line
	closed := map[string][]string{}
	nothing := 0
	for name, h := range hosts {
		switch {
		case h.Closed != "":
			closed[h.Closed] = append(closed[h.Closed], name)
			continue
		case len(h.Found) == 0:
			nothing++
			continue
		}
		l := line{host: name}
		var kinds, places, notes []string
		for kind, where := range h.Found {
			kinds = append(kinds, kind)
			for _, w := range where {
				if !slices.Contains(places, w) {
					places = append(places, w)
				}
			}
		}
		sort.Strings(kinds)
		sort.Strings(places)
		if lists.Contains(lists.Dir("trackers"), name) {
			notes = append(notes, "tracker")
		}
		if h.Unencrypted {
			notes = append(notes, "NOT ENCRYPTED")
		}
		l.data, l.where, l.note = strings.Join(kinds, ", "), strings.Join(places, ", "), strings.Join(notes, ", ")
		lines = append(lines, l)
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].host < lines[j].host })
	fmt.Printf("%s, last inspected %s\n", clean(sessions[0].App), sessions[0].Started.Local().Format("2 Jan 15:04"))
	if len(lines) > 0 {
		if err := table("  SITE\tPERSONAL DATA SENT\tFOUND IN\tNOTE", len(lines), func(i int) string {
			l := lines[i]
			return fmt.Sprintf("  %s\t%s\t%s\t%s", l.host, l.data, l.where, l.note)
		}); err != nil {
			return err
		}
	}
	fmt.Printf("  %d other sites got nothing recognisable.\n", nothing)
	for _, why := range []struct{ id, text string }{
		{"private", "Not opened, because they handle money or you listed them"},
		{"refused", "Not opened, because the app refused inspection"},
	} {
		if names := closed[why.id]; len(names) > 0 {
			sort.Strings(names)
			fmt.Printf("  %s: %s\n", why.text, clean(strings.Join(names, ", ")))
		}
	}
	return nil
}
