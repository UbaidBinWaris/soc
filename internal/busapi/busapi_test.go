package busapi

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/UbaidBinWaris/soc/internal/firewall"
	"github.com/UbaidBinWaris/soc/internal/store"
	"github.com/godbus/dbus/v5"
)

type fakeBackend struct{}

func (fakeBackend) StatusJSON() any                   { return "alive" }
func (fakeBackend) Firewall() *firewall.Server        { return nil }
func (fakeBackend) Store() *store.Store               { return nil }
func (fakeBackend) SetOption(string, bool) error      { return nil }
func (fakeBackend) UpdateLists(context.Context) error { return nil }

// startBus runs a private session bus and returns a function that stops it.
func startBus(t *testing.T, address string) (stop func()) {
	t.Helper()
	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--nopidfile", "--address="+address)
	if err := cmd.Start(); err != nil {
		t.Skip("needs dbus-daemon: ", err)
	}
	stop = func() { cmd.Process.Kill(); cmd.Wait() }
	t.Cleanup(stop)
	return stop
}

// answers asks a new client, as the GNOME menu does after a login.
func answers(t *testing.T) {
	t.Helper()
	var err error
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		var conn *dbus.Conn
		if conn, err = dbus.ConnectSessionBus(); err != nil {
			continue
		}
		var status string
		err = conn.Object(Name, Path).Call(Iface+".Status", 0).Store(&status)
		conn.Close()
		if err == nil {
			return
		}
	}
	t.Fatal("no answer on the bus: ", err)
}

// GNOME restarts the session bus at every logout, while the service runs on.
func TestSurvivesBusRestart(t *testing.T) {
	address := "unix:path=" + filepath.Join(t.TempDir(), "bus")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", address)
	stop := startBus(t, address)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if conn, err := dbus.ConnectSessionBus(); err == nil {
			conn.Close()
			break
		}
	}
	bus, err := Serve(t.Context(), fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	answers(t)
	stop()
	bus.Changed() // must not fail while there is no bus
	startBus(t, address)
	answers(t)
}
