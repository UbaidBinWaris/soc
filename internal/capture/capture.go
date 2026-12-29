// Package capture keeps a rolling window of raw packets using Wireshark's
// dumpcap, which already has the needed privileges. Nothing here runs as root.
package capture

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	files      = 16
	checkEvery = 5 * time.Second
)

type State struct {
	Running bool   `json:"running"`
	Iface   string `json:"iface"`
	Bytes   int64  `json:"bytes"`
	Dir     string `json:"dir"`
	Error   string `json:"error,omitempty"`
}

type Capture struct {
	dir   string
	bin   string
	iface func() (string, error)

	mu    sync.Mutex
	state State
}

func New(dir string) *Capture {
	return &Capture{dir: dir, bin: "dumpcap", iface: DefaultInterface, state: State{Dir: dir}}
}

func (c *Capture) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.state
	s.Bytes = total(list(c.dir))
	return s
}

func (c *Capture) set(running bool, iface string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.Running, c.state.Iface, c.state.Error = running, iface, ""
	if err != nil {
		c.state.Error = err.Error()
	}
}

// Run captures until the context ends, following the default route when the
// machine changes networks.
func (c *Capture) Run(ctx context.Context, maxMB int) {
	defer c.set(false, "", nil)
	wait := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := c.once(ctx, maxMB)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		if err != nil {
			c.set(false, "", err)
			slog.Warn("packet capture stopped, retrying", "err", err, "in", wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func (c *Capture) once(ctx context.Context, maxMB int) error {
	iface, err := c.iface()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	if err := prune(c.dir, int64(maxMB)*1e6); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, "-q", "-i", iface,
		"-b", fmt.Sprintf("filesize:%d", maxMB*1000/files), "-b", fmt.Sprintf("files:%d", files),
		"-w", filepath.Join(c.dir, "soc.pcapng"))
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var out strings.Builder
	cmd.Stderr = &limited{w: &out, left: 4096}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.set(true, iface, nil)
	slog.Info("capturing packets", "interface", iface, "limit_mb", maxMB)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			if ctx.Err() != nil {
				return nil
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			return fmt.Errorf("dumpcap exited: %v: %s", err, lines[len(lines)-1])
		case <-tick.C:
			if err := prune(c.dir, int64(maxMB)*1e6); err != nil {
				slog.Error("could not delete old packets", "err", err)
			}
			if now, err := c.iface(); err != nil || now != iface {
				cancel()
				<-done
				return nil
			}
		}
	}
}

type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if n := min(len(p), l.left); n > 0 {
		l.w.Write(p[:n])
		l.left -= n
	}
	return len(p), nil
}

type file struct {
	path string
	size int64
	mod  time.Time
}

// list returns our capture files, oldest first.
func list(dir string) []file {
	paths, _ := filepath.Glob(filepath.Join(dir, "soc_*.pcapng"))
	var out []file
	for _, p := range paths {
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
			out = append(out, file{p, info.Size(), info.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mod.Before(out[j].mod) })
	return out
}

// Files returns the capture files, oldest first.
func Files(dir string) []string {
	var out []string
	for _, f := range list(dir) {
		out = append(out, f.path)
	}
	return out
}

func total(fs []file) (n int64) {
	for _, f := range fs {
		n += f.size
	}
	return n
}

// prune deletes the oldest files until the limit is met. The newest file is
// always kept, because dumpcap is writing to it.
func prune(dir string, limit int64) error {
	fs := list(dir)
	sum := total(fs)
	var errs []error
	for i := 0; i < len(fs)-1 && sum > limit; i++ {
		if err := os.Remove(fs[i].path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		sum -= fs[i].size
	}
	return errors.Join(errs...)
}

// DefaultInterface is the interface carrying the default route.
func DefaultInterface() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return defaultRoute(f)
}

func defaultRoute(r io.Reader) (string, error) {
	best, bestMetric := "", int(^uint(0)>>1)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		var metric int
		if _, err := fmt.Sscan(f[6], &metric); err == nil && metric < bestMetric {
			best, bestMetric = f[0], metric
		}
	}
	if best == "" {
		return "", errors.New("no internet connection")
	}
	return best, sc.Err()
}
