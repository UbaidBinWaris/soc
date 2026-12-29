// Package busapi exposes the service on the user's session bus for the GNOME
// extension and the soc command. Structured values are passed as JSON.
package busapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/UbaidBinWaris/soc/internal/config"
	"github.com/UbaidBinWaris/soc/internal/firewall"
	"github.com/UbaidBinWaris/soc/internal/store"
	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
)

const (
	Name  = "io.github.UbaidBinWaris.Soc"
	Path  = dbus.ObjectPath("/io/github/UbaidBinWaris/Soc")
	Iface = Name
)

// Backend is what the bus needs from the service.
type Backend interface {
	StatusJSON() any
	Firewall() *firewall.Server
	Store() *store.Store
	SetOption(name string, on bool) error
	UpdateLists(ctx context.Context) error
}

type api struct{ b Backend }

func fail(err error) *dbus.Error {
	if err == nil {
		return nil
	}
	return dbus.NewError(Iface+".Error", []any{err.Error()})
}

func encode(v any) (string, *dbus.Error) {
	raw, err := json.Marshal(v)
	return string(raw), fail(err)
}

func (a api) Status() (string, *dbus.Error)  { return encode(a.b.StatusJSON()) }
func (a api) Prompts() (string, *dbus.Error) { return encode(a.b.Firewall().Prompts()) }

type appRow struct {
	store.AppTotal
	Level config.Level `json:"level"`
}

func (a api) Apps() (string, *dbus.Error) {
	levels := a.b.Firewall().Config().Levels
	rows := []appRow{}
	seen := map[string]bool{}
	for _, t := range a.b.Store().Apps() {
		l := levels[t.App]
		if l == "" {
			l = config.Unset
		}
		rows = append(rows, appRow{t, l})
		seen[t.App] = true
	}
	for app, l := range levels { // decided earlier, not seen today
		if !seen[app] {
			rows = append(rows, appRow{store.AppTotal{App: app, Name: app}, l})
		}
	}
	return encode(rows)
}

type hostRow struct {
	store.HostTotal
	Decision string `json:"decision,omitempty"`
}

func (a api) Hosts(app string) (string, *dbus.Error) {
	decided := a.b.Firewall().Config().Hosts[app]
	rows := []hostRow{}
	for _, h := range a.b.Store().Hosts(app) {
		row := hostRow{HostTotal: h}
		if allowed, ok := decided[h.Host]; ok {
			row.Decision = map[bool]string{true: "allow", false: "block"}[allowed]
		}
		rows = append(rows, row)
	}
	return encode(rows)
}

func (a api) Events(n uint32, app string) (string, *dbus.Error) {
	return encode(a.b.Store().Recent(int(min(n, 5000)), app))
}

func (a api) SetMode(mode string) *dbus.Error {
	m, err := config.ParseMode(mode)
	if err != nil {
		return fail(err)
	}
	return fail(a.b.Firewall().SetMode(m))
}

func (a api) SetLevel(app, level string) *dbus.Error {
	l, err := config.ParseLevel(level)
	if err != nil {
		return fail(err)
	}
	return fail(a.b.Firewall().SetLevel(app, l))
}

func (a api) SetHost(app, host, decision string) *dbus.Error {
	allow, forget, err := parseDecision(decision)
	if err != nil {
		return fail(err)
	}
	if forget {
		return fail(a.b.Firewall().SetHost(app, host, nil))
	}
	return fail(a.b.Firewall().SetHost(app, host, &allow))
}

// Answer takes "allow" or "block" for this destination, or a level for the app.
func (a api) Answer(id, answer string) *dbus.Error {
	if allow, forget, err := parseDecision(answer); err == nil && !forget {
		return fail(a.b.Firewall().Answer(id, allow, ""))
	}
	l, err := config.ParseLevel(answer)
	if err != nil || l == config.Unset {
		return fail(fmt.Errorf("unknown answer %q", answer))
	}
	return fail(a.b.Firewall().Answer(id, false, l))
}

func parseDecision(s string) (allow, forget bool, err error) {
	switch s {
	case "allow":
		return true, false, nil
	case "block":
		return false, false, nil
	case "forget":
		return false, true, nil
	}
	return false, false, fmt.Errorf("unknown decision %q (use allow, block or forget)", s)
}

func (a api) SetOption(name string, on bool) *dbus.Error { return fail(a.b.SetOption(name, on)) }

func (a api) UpdateLists() *dbus.Error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return fail(a.b.UpdateLists(ctx))
}

// Bus is the service's place on the session bus.
type Bus struct{ conn atomic.Pointer[dbus.Conn] }

// Serve claims the bus name and keeps it until ctx ends. It fails if another
// copy is already running.
func Serve(ctx context.Context, b Backend) (*Bus, error) {
	conn, err := connect(b)
	if err != nil {
		return nil, err
	}
	bus := &Bus{}
	bus.conn.Store(conn)
	go bus.keep(ctx, b)
	return bus, nil
}

// keep connects again when the bus goes away. GNOME restarts the bus at every
// logout, while this service can run on into the next login.
func (b *Bus) keep(ctx context.Context, backend Backend) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.conn.Load().Context().Done():
		}
		for wait := time.Second; ; wait = min(2*wait, 10*time.Second) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			conn, err := connect(backend)
			if err == nil {
				b.conn.Store(conn)
				slog.Info("connected to the new session bus")
				break
			}
			slog.Warn("no session bus, retrying", "err", err)
		}
	}
}

func connect(b Backend) (*dbus.Conn, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, err
	}
	a := api{b}
	node := &introspect.Node{Name: string(Path), Interfaces: []introspect.Interface{
		introspect.IntrospectData,
		{Name: Iface, Methods: introspect.Methods(a), Signals: []introspect.Signal{
			{Name: "Changed"}, {Name: "Prompt", Args: []introspect.Arg{{Name: "json", Type: "s"}}},
		}},
	}}
	if err := errors.Join(conn.Export(a, Path, Iface),
		conn.Export(introspect.NewIntrospectable(node), Path, "org.freedesktop.DBus.Introspectable")); err != nil {
		conn.Close()
		return nil, err
	}
	reply, err := conn.RequestName(Name, dbus.NameFlagDoNotQueue)
	if err == nil && reply != dbus.RequestNameReplyPrimaryOwner {
		err = errors.New("socd is already running")
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (b *Bus) Changed() { b.conn.Load().Emit(Path, Iface+".Changed") }

func (b *Bus) Prompt(p firewall.Prompt) {
	if raw, err := json.Marshal(p); err == nil {
		b.conn.Load().Emit(Path, Iface+".Prompt", string(raw))
	}
}

func (b *Bus) Close() error { return b.conn.Load().Close() }
