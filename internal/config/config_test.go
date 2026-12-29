package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSocketFollowsTheDaemon(t *testing.T) {
	file := filepath.Join(t.TempDir(), "daemon.json")
	for address, want := range map[string]string{
		"unix:///run/soc/osui.sock": "/run/soc/osui.sock",
		"unix:/tmp/osui.sock":       "/tmp/osui.sock",
		"127.0.0.1:50051":           "",
		"":                          "",
	} {
		os.WriteFile(file, []byte(`{"Server":{"Address":"`+address+`"},"DefaultAction":"allow"}`), 0o600)
		got, err := Default().SocketPath(file)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q gave %q, %v", address, got, err)
		}
	}
	c := Default()
	c.Socket = "/x.sock"
	if got, _ := c.SocketPath("/missing"); got != "/x.sock" {
		t.Errorf("a socket set by the user was ignored: %q", got)
	}
}

func TestADamagedPolicyIsNotReplacedByDefaults(t *testing.T) {
	t.Setenv("SOC_CONFIG_DIR", t.TempDir())
	c := Default()
	c.Levels["/bin/app"] = Blocked
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(); err != nil || got.Levels["/bin/app"] != Blocked {
		t.Fatalf("saved policy did not load: %v %v", got, err)
	}
	os.WriteFile(path(), []byte(`{"mode":"obs`), 0o600)
	if _, err := Load(); err == nil {
		t.Error("a damaged policy was accepted, which would silently drop every block")
	}
}
