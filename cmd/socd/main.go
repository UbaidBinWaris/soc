// socd is the background service. It runs as the logged-in user.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/UbaidBinWaris/soc/internal/blocklist"
	"github.com/UbaidBinWaris/soc/internal/busapi"
	"github.com/UbaidBinWaris/soc/internal/capture"
	"github.com/UbaidBinWaris/soc/internal/config"
	"github.com/UbaidBinWaris/soc/internal/firewall"
	"github.com/UbaidBinWaris/soc/internal/rules"
	"github.com/UbaidBinWaris/soc/internal/store"
)

const listMaxAge = 24 * time.Hour

type service struct {
	ctx   context.Context
	fw    *firewall.Server
	st    *store.Store
	lists *blocklist.Store
	cap   *capture.Capture
	bus   atomic.Pointer[busapi.Bus]
	dirty chan struct{}

	mu          sync.Mutex
	stopCapture func()
	net         netRate
	updating    sync.Mutex
}

type netRate struct {
	Iface  string  `json:"iface"`
	RxRate float64 `json:"rx_rate"`
	TxRate float64 `json:"tx_rate"`
	rx, tx uint64
	at     time.Time
}

func main() {
	if err := run(); err != nil {
		slog.Error("socd stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if exe, err := os.Executable(); err == nil {
		rules.SystemApps = append(rules.SystemApps, exe) // needed to update blocklists
	}
	s := &service{ctx: ctx, dirty: make(chan struct{}, 1)}
	s.lists = blocklist.New(filepath.Join(config.DataDir(), "lists"))
	if err := errors.Join(s.lists.WriteCore(), s.lists.LoadAll()); err != nil {
		return err
	}
	if s.st, err = store.Open(filepath.Join(config.DataDir(), "events")); err != nil {
		return err
	}
	defer s.st.Close()
	s.cap = capture.New(filepath.Join(config.DataDir(), "packets"))
	s.fw = firewall.New(cfg, s.st, s.lists, firewall.Hooks{
		Prompt: func(p firewall.Prompt) {
			if b := s.bus.Load(); b != nil {
				b.Prompt(p)
			}
		},
		Changed: s.changed,
	})
	bus, err := busapi.Serve(ctx, s)
	if err != nil {
		return err
	}
	defer bus.Close()
	s.bus.Store(bus)
	socket, err := cfg.SocketPath(config.DaemonConfig)
	if err != nil {
		return err
	}
	l, err := firewall.Listen(socket)
	if err != nil {
		return err
	}
	if cfg.Capture.Enabled {
		s.startCapture()
	}
	defer s.haltCapture()
	go s.background()
	slog.Info("socd running", "mode", cfg.Mode, "socket", socket)
	return s.fw.Serve(ctx, l)
}

func (s *service) changed() {
	select {
	case s.dirty <- struct{}{}:
	default:
	}
}

func (s *service) background() {
	second, slow := time.NewTicker(2*time.Second), time.NewTicker(time.Hour)
	defer second.Stop()
	defer slow.Stop()
	s.maintain()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.dirty:
			s.bus.Load().Changed()
			time.Sleep(200 * time.Millisecond) // merge bursts into one signal
		case <-second.C:
			s.measure()
			if err := s.st.Flush(); err != nil {
				slog.Error("could not save the connection log", "err", err)
			}
		case <-slow.C:
			s.maintain()
		}
	}
}

func (s *service) maintain() {
	if err := s.st.Prune(s.fw.Config().RetentionDays); err != nil {
		slog.Error("could not delete old logs", "err", err)
	}
	for category := range blocklist.Sources {
		if time.Since(s.lists.Updated(category)) > listMaxAge {
			go func() {
				if err := s.UpdateLists(s.ctx); err != nil {
					slog.Warn("blocklists not updated, keeping the old ones", "err", err)
				}
			}()
			return
		}
	}
}

func (s *service) measure() {
	iface, err := capture.DefaultInterface()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.net = netRate{}
		return
	}
	n := netRate{Iface: iface, at: time.Now()}
	n.rx = counter(iface, "rx_bytes")
	n.tx = counter(iface, "tx_bytes")
	if secs := n.at.Sub(s.net.at).Seconds(); s.net.Iface == iface && secs > 0 && n.rx >= s.net.rx && n.tx >= s.net.tx {
		n.RxRate, n.TxRate = float64(n.rx-s.net.rx)/secs, float64(n.tx-s.net.tx)/secs
	}
	s.net = n
}

func counter(iface, name string) uint64 {
	raw, _ := os.ReadFile(filepath.Join("/sys/class/net", iface, "statistics", name))
	n, _ := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	return n
}

func (s *service) startCapture() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopCapture != nil {
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	maxMB := s.fw.Config().Capture.MaxMB
	go func() { defer close(done); s.cap.Run(ctx, maxMB) }()
	s.stopCapture = func() { cancel(); <-done }
}

func (s *service) haltCapture() {
	s.mu.Lock()
	stop := s.stopCapture
	s.stopCapture = nil
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// --- busapi.Backend ---

func (s *service) Firewall() *firewall.Server { return s.fw }
func (s *service) Store() *store.Store        { return s.st }

type listInfo struct {
	On      bool      `json:"on"`
	Count   int       `json:"count"`
	Updated time.Time `json:"updated"`
}

func (s *service) StatusJSON() any {
	cfg := s.fw.Config()
	s.mu.Lock()
	n := s.net
	s.mu.Unlock()
	info := func(on bool, c string) listInfo { return listInfo{on, s.lists.Count(c), s.lists.Updated(c)} }
	return map[string]any{
		"firewall": s.fw.Status(), "net": n, "capture": s.cap.State(),
		"malware":  info(cfg.BlockMalware, "malware"),
		"trackers": info(cfg.BlockTrackers, "trackers"),
	}
}

func (s *service) SetOption(name string, on bool) error {
	var edit func(*config.Config)
	switch name {
	case "trackers":
		edit = func(c *config.Config) { c.BlockTrackers = on }
	case "malware":
		edit = func(c *config.Config) { c.BlockMalware = on }
	case "capture":
		edit = func(c *config.Config) { c.Capture.Enabled = on }
	default:
		return fmt.Errorf("unknown option %q (use trackers, malware or capture)", name)
	}
	if err := s.fw.Update(func(c *config.Config) error { edit(c); return nil }); err != nil {
		return err
	}
	if name == "capture" {
		if on {
			s.startCapture()
		} else {
			s.haltCapture()
		}
	}
	return nil
}

func (s *service) UpdateLists(ctx context.Context) error {
	s.updating.Lock()
	defer s.updating.Unlock()
	var errs []error
	for category := range blocklist.Sources {
		n, err := s.lists.Update(ctx, category)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		slog.Info("blocklist updated", "list", category, "domains", n)
	}
	s.fw.Reload()
	return errors.Join(errs...)
}
