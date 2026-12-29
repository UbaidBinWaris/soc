// Package config holds the user's policy: the single source of truth that is
// synced to the OpenSnitch daemon every time it connects.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Mode string

const (
	Observe  Mode = "observe"  // log everything, block only what policy blocks
	Ask      Mode = "ask"      // unknown apps are blocked until the user decides
	Lockdown Mode = "lockdown" // unknown apps are blocked without asking
)

func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case Observe, Ask, Lockdown:
		return m, nil
	}
	return "", fmt.Errorf("unknown mode %q (use observe, ask or lockdown)", s)
}

// Level is how much network access one app gets.
type Level string

const (
	Full     Level = "full"     // everything except known malware
	Standard Level = "standard" // everything except malware and trackers
	Limited  Level = "limited"  // only destinations approved for this app
	Blocked  Level = "blocked"  // nothing
	Unset    Level = "unset"    // no decision yet: the mode decides
)

func ParseLevel(s string) (Level, error) {
	switch l := Level(s); l {
	case Full, Standard, Limited, Blocked, Unset:
		return l, nil
	}
	return "", fmt.Errorf("unknown level %q (use full, standard, limited, blocked or unset)", s)
}

type Capture struct {
	Enabled bool `json:"enabled"`
	MaxMB   int  `json:"max_mb"`
}

type Config struct {
	Mode          Mode                       `json:"mode"`
	Socket        string                     `json:"socket"` // empty: wherever the daemon is set to look
	BlockTrackers bool                       `json:"block_trackers"`
	BlockMalware  bool                       `json:"block_malware"`
	RetentionDays int                        `json:"retention_days"`
	Capture       Capture                    `json:"capture"`
	Levels        map[string]Level           `json:"levels"` // executable path -> level
	Hosts         map[string]map[string]bool `json:"hosts"`  // executable path -> host or IP -> allowed
}

func Default() Config {
	return Config{
		Mode:          Observe,
		BlockMalware:  true,
		RetentionDays: 14,
		Capture:       Capture{Enabled: true, MaxMB: 1024},
		Levels:        map[string]Level{},
		Hosts:         map[string]map[string]bool{},
	}
}

// Clone returns a deep copy, so callers can edit without sharing maps.
func (c Config) Clone() Config {
	out := c
	out.Levels = make(map[string]Level, len(c.Levels))
	for k, v := range c.Levels {
		out.Levels[k] = v
	}
	out.Hosts = make(map[string]map[string]bool, len(c.Hosts))
	for app, hosts := range c.Hosts {
		m := make(map[string]bool, len(hosts))
		for h, allowed := range hosts {
			m[h] = allowed
		}
		out.Hosts[app] = m
	}
	return out
}

func (c Config) Validate() error {
	if _, err := ParseMode(string(c.Mode)); err != nil {
		return err
	}
	for app, l := range c.Levels {
		if _, err := ParseLevel(string(l)); err != nil {
			return fmt.Errorf("%s: %w", app, err)
		}
	}
	if c.Capture.MaxMB < 64 || c.Capture.MaxMB > 102400 {
		return fmt.Errorf("capture.max_mb must be between 64 and 102400, got %d", c.Capture.MaxMB)
	}
	if c.RetentionDays < 1 {
		return errors.New("retention_days must be at least 1")
	}
	return nil
}

func Dir() string {
	if d := os.Getenv("SOC_CONFIG_DIR"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(base, "soc")
}

func DataDir() string {
	if d := os.Getenv("SOC_DATA_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "soc")
	}
	return filepath.Join(os.Getenv("HOME"), ".local", "share", "soc")
}

// DaemonConfig is where OpenSnitch keeps its settings. Anyone may read it.
const DaemonConfig = "/etc/opensnitchd/default-config.json"

// SocketPath is where to wait for the daemon.
func (c Config) SocketPath(daemonConfig string) (string, error) {
	if c.Socket != "" {
		return c.Socket, nil
	}
	raw, err := os.ReadFile(daemonConfig)
	if err != nil {
		return "", fmt.Errorf("is OpenSnitch installed? %w", err)
	}
	var d struct{ Server struct{ Address string } }
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", fmt.Errorf("%s: %w", daemonConfig, err)
	}
	p := strings.TrimPrefix(strings.TrimPrefix(d.Server.Address, "unix:"), "//")
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%s: Server.Address is %q, but a unix socket is needed", daemonConfig, d.Server.Address)
	}
	return p, nil
}

func path() string { return filepath.Join(Dir(), "config.json") }

// Load reads the policy, or returns defaults when none has been saved yet.
// A damaged file is an error: silently using defaults would drop every block.
func Load() (Config, error) {
	c := Default()
	raw, err := os.ReadFile(path())
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("%s is not valid: %w", path(), err)
	}
	if c.Levels == nil {
		c.Levels = map[string]Level{}
	}
	if c.Hosts == nil {
		c.Hosts = map[string]map[string]bool{}
	}
	return c, c.Validate()
}

// Save writes atomically, so a crash cannot leave a half-written policy.
func (c Config) Save() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(Dir(), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path())
}
