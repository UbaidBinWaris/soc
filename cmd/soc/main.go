// soc is the command-line interface to socd.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/UbaidBinWaris/soc/internal/busapi"
	"github.com/UbaidBinWaris/soc/internal/capture"
	"github.com/UbaidBinWaris/soc/internal/config"
	"github.com/UbaidBinWaris/soc/internal/store"
	"github.com/godbus/dbus/v5"
)

const usage = `soc - see and control what your apps send

  soc status                         overall state
  soc apps                           today's connections per app
  soc hosts <app>                    where one app connects
  soc events [-f] [-n N] [app]       latest connections (-f keeps watching)
  soc packets [wireshark filter]     raw packets from the newest capture file

  soc inspect <program> [arguments]  run a program and see what personal data it sends
  soc shared [program]               what inspected programs have sent so far

  soc mode observe|ask|lockdown      what happens to apps without a level
  soc level <app> full|standard|limited|blocked|unset
  soc allow|block|forget <app> <host>
  soc prompts                        questions waiting for an answer
  soc answer <id> allow|block|<level>

  soc trackers|malware|capture on|off
  soc update                         refresh the blocklists

<app> is a full path, or a name shown by "soc apps".
`

type client struct{ obj dbus.BusObject }

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "--help" || os.Args[1] == "-h" {
		fmt.Print(usage)
		return
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "soc:", err)
		os.Exit(1)
	}
}

func need(args []string, n int) error {
	if len(args) != n {
		return fmt.Errorf("wrong number of arguments, see \"soc help\"")
	}
	return nil
}

func run(cmd string, args []string) error {
	switch cmd {
	case "packets":
		return packets(args)
	case "shared":
		return shared(args)
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	c := client{conn.Object(busapi.Name, busapi.Path)}

	switch cmd {
	case "status":
		return c.status()
	case "apps":
		return c.apps()
	case "hosts":
		if err := need(args, 1); err != nil {
			return err
		}
		return c.hosts(args[0])
	case "events":
		return c.events(args)
	case "prompts":
		var ps []struct {
			ID, App, Host string
			Port          uint32
			Category      string
		}
		if err := c.get(&ps, "Prompts"); err != nil {
			return err
		}
		return table("ID\tAPP\tWANTS TO REACH\tNOTE", len(ps), func(i int) string {
			return fmt.Sprintf("%s\t%s\t%s:%d\t%s", ps[i].ID, ps[i].App, ps[i].Host, ps[i].Port, ps[i].Category)
		})
	case "mode":
		if err := need(args, 1); err != nil {
			return err
		}
		return c.call("SetMode", args[0])
	case "answer":
		if err := need(args, 2); err != nil {
			return err
		}
		return c.call("Answer", args[0], args[1])
	case "level":
		if err := need(args, 2); err != nil {
			return err
		}
		app, err := c.resolve(args[0])
		if err != nil {
			return err
		}
		return c.call("SetLevel", app, args[1])
	case "allow", "block", "forget":
		if err := need(args, 2); err != nil {
			return err
		}
		app, err := c.resolve(args[0])
		if err != nil {
			return err
		}
		return c.call("SetHost", app, args[1], cmd)
	case "trackers", "malware", "capture":
		if err := need(args, 1); err != nil {
			return err
		}
		if args[0] != "on" && args[0] != "off" {
			return fmt.Errorf("use \"soc %s on\" or \"soc %s off\"", cmd, cmd)
		}
		return c.call("SetOption", cmd, args[0] == "on")
	case "inspect":
		return c.inspect(args)
	case "update":
		return c.call("UpdateLists")
	}
	return fmt.Errorf("unknown command %q, see \"soc help\"", cmd)
}

func (c client) call(method string, args ...any) error {
	return explain(c.obj.Call(busapi.Iface+"."+method, 0, args...).Err)
}

func explain(err error) error {
	if e, ok := err.(dbus.Error); ok && e.Name == "org.freedesktop.DBus.Error.ServiceUnknown" {
		return fmt.Errorf("the service is not running; start it with: systemctl --user start socd")
	}
	return err
}

func (c client) get(into any, method string, args ...any) error {
	var raw string
	if err := c.obj.Call(busapi.Iface+"."+method, 0, args...).Store(&raw); err != nil {
		return explain(err)
	}
	return json.Unmarshal([]byte(raw), into)
}

type appRow struct {
	store.AppTotal
	Level string `json:"level"`
}

func (c client) resolve(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	var rows []appRow
	if err := c.get(&rows, "Apps"); err != nil {
		return "", err
	}
	found := map[string]bool{}
	for _, r := range rows {
		if r.Name == name || filepath.Base(r.App) == name {
			found[r.App] = true
		}
	}
	if len(found) == 1 {
		for app := range found {
			return app, nil
		}
	}
	if len(found) == 0 {
		return "", fmt.Errorf("no app named %q seen today; use its full path", name)
	}
	var all []string
	for app := range found {
		all = append(all, app)
	}
	return "", fmt.Errorf("%q matches several programs, use one of: %s", name, strings.Join(all, ", "))
}

// clean stops a hostile host or app name from sending terminal control codes.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 && r != '\t' || r == 127 || r >= 0x80 && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

func table(head string, n int, row func(int) string) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, head)
	for i := range n {
		fmt.Fprintln(w, clean(row(i)))
	}
	return w.Flush()
}

func (c client) apps() error {
	var rows []appRow
	if err := c.get(&rows, "Apps"); err != nil {
		return err
	}
	return table("APP\tLEVEL\tCONNECTIONS\tBLOCKED\tTRACKERS\tHOSTS\tPROGRAM", len(rows), func(i int) string {
		r := rows[i]
		return fmt.Sprintf("%s\t%s\t%d\t%d\t%d\t%d\t%s", r.Name, r.Level, r.Count, r.Blocked, r.Trackers, r.Hosts, r.App)
	})
}

func (c client) hosts(name string) error {
	app, err := c.resolve(name)
	if err != nil {
		return err
	}
	var rows []struct {
		store.HostTotal
		Decision string `json:"decision"`
	}
	if err := c.get(&rows, "Hosts", app); err != nil {
		return err
	}
	return table("HOST\tCONNECTIONS\tBLOCKED\tTYPE\tYOUR RULE", len(rows), func(i int) string {
		r := rows[i]
		return fmt.Sprintf("%s\t%d\t%d\t%s\t%s", r.Host, r.Count, r.Blocked, r.Category, r.Decision)
	})
}

func (c client) events(args []string) error {
	follow, n, app := false, 30, ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-f":
			follow = true
		case "-n":
			if i++; i >= len(args) {
				return fmt.Errorf("-n needs a number")
			}
			v, err := strconv.Atoi(args[i])
			if err != nil || v < 1 {
				return fmt.Errorf("-n needs a number above 0")
			}
			n = v
		default:
			path, err := c.resolve(args[i])
			if err != nil {
				return err
			}
			app = path
		}
	}
	var last time.Time
	for {
		var evs []store.Event
		if err := c.get(&evs, "Events", uint32(n), app); err != nil {
			return err
		}
		for i := len(evs) - 1; i >= 0; i-- {
			e := evs[i]
			if !e.Time.After(last) {
				continue
			}
			last = e.Time
			mark := "  "
			if e.Action != "allow" {
				mark = "X "
			}
			fmt.Println(clean(fmt.Sprintf("%s%s  %-24s %-4s %s:%d %s", mark, e.Time.Format("15:04:05"), e.Name, e.Proto, e.Dest(), e.Port, e.Category)))
		}
		if !follow {
			return nil
		}
		n = 1000
		time.Sleep(time.Second)
	}
}

func (c client) status() error {
	type list struct {
		On      bool
		Count   int
		Updated time.Time
	}
	var s struct {
		Firewall struct {
			Connected   bool
			Version     string
			Mode        config.Mode
			Rules       int
			Connections int
			Blocked     int
			Prompts     int
			LastError   string `json:"last_error"`
		}
		Net struct {
			Iface  string
			RxRate float64 `json:"rx_rate"`
			TxRate float64 `json:"tx_rate"`
		}
		Capture           capture.State
		Malware, Trackers list
	}
	if err := c.get(&s, "Status"); err != nil {
		return err
	}
	fw := "NOT CONNECTED - nothing is being blocked"
	if s.Firewall.Connected {
		fw = fmt.Sprintf("connected (OpenSnitch %s), %d rules", s.Firewall.Version, s.Firewall.Rules)
	}
	fmt.Printf("Firewall   %s\nMode       %s, %d questions waiting\nTraffic    %d connections today, %d blocked\n",
		fw, s.Firewall.Mode, s.Firewall.Prompts, s.Firewall.Connections, s.Firewall.Blocked)
	if s.Firewall.LastError != "" {
		fmt.Println("Error      " + clean(s.Firewall.LastError))
	}
	fmt.Printf("Speed      %s down, %s up on %s\n", rate(s.Net.RxRate), rate(s.Net.TxRate), s.Net.Iface)
	show := func(name string, l list) {
		state := "off"
		if l.On {
			state = "on"
		}
		age := "never downloaded"
		if !l.Updated.IsZero() {
			age = "updated " + l.Updated.Format("2 Jan 15:04")
		}
		fmt.Printf("%-10s blocking %s, %d domains, %s\n", name, state, l.Count, age)
	}
	show("Malware", s.Malware)
	show("Trackers", s.Trackers)
	pk := "off"
	if s.Capture.Running {
		pk = "recording " + s.Capture.Iface
	}
	if s.Capture.Error != "" {
		pk = "FAILED: " + clean(s.Capture.Error)
	}
	fmt.Printf("Packets    %s, %.0f MB kept in %s\n", pk, float64(s.Capture.Bytes)/1e6, s.Capture.Dir)
	return nil
}

func rate(b float64) string {
	if b >= 1e6 {
		return fmt.Sprintf("%.1f MB/s", b/1e6)
	}
	return fmt.Sprintf("%.0f KB/s", b/1e3)
}

func packets(args []string) error {
	files := capture.Files(filepath.Join(config.DataDir(), "packets"))
	if len(files) == 0 {
		return fmt.Errorf("no packets recorded yet; turn it on with: soc capture on")
	}
	cmd := []string{"-n", "-r", files[len(files)-1]}
	if len(args) > 0 {
		cmd = append(cmd, "-Y", strings.Join(args, " "))
	}
	t := exec.Command("tshark", cmd...)
	t.Stdout, t.Stderr = os.Stdout, os.Stderr
	return t.Run()
}
