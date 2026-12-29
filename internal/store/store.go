// Package store keeps the connection log: recent events and per-app totals in
// memory, and one JSON-lines file per day on disk.
//
// Command-line arguments and environment variables are never stored, because
// they often contain passwords and tokens.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	recentMax   = 5000
	hostsPerApp = 500
)

type Event struct {
	Time     time.Time `json:"time"`
	App      string    `json:"app"`
	Name     string    `json:"name"`
	PID      uint32    `json:"pid"`
	UID      uint32    `json:"uid"`
	Proto    string    `json:"proto"`
	Host     string    `json:"host,omitempty"`
	IP       string    `json:"ip"`
	Port     uint32    `json:"port"`
	Action   string    `json:"action"`
	Rule     string    `json:"rule"`
	Category string    `json:"category,omitempty"`
}

// Dest is the host name when known, otherwise the address.
func (e Event) Dest() string {
	if e.Host != "" {
		return e.Host
	}
	return e.IP
}

type HostTotal struct {
	Host     string    `json:"host"`
	Count    int       `json:"count"`
	Blocked  int       `json:"blocked"`
	Category string    `json:"category,omitempty"`
	Last     time.Time `json:"last"`
}

type AppTotal struct {
	App      string    `json:"app"`
	Name     string    `json:"name"`
	Count    int       `json:"count"`
	Blocked  int       `json:"blocked"`
	Trackers int       `json:"trackers"`
	Hosts    int       `json:"hosts"`
	Last     time.Time `json:"last"`
}

type app struct {
	AppTotal
	hosts map[string]*HostTotal
}

type Store struct {
	dir string
	now func() time.Time

	mu     sync.Mutex
	recent []Event
	apps   map[string]*app
	day    string
	file   *os.File
	w      *bufio.Writer
}

// Open loads today's log so totals survive a restart.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, now: time.Now, apps: map[string]*app{}}
	s.day = s.now().Format(time.DateOnly)
	return s, s.load()
}

func (s *Store) path(day string) string { return filepath.Join(s.dir, day+".jsonl") }

func (s *Store) load() error {
	f, err := os.Open(s.path(s.day))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e Event
		// A power cut can truncate the last line; skip what does not parse.
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			s.count(e)
		}
	}
	return sc.Err()
}

func (s *Store) Add(e Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if day := s.now().Format(time.DateOnly); day != s.day {
		s.closeFile()
		s.day, s.apps = day, map[string]*app{}
	}
	s.count(e)
	if s.file == nil {
		f, err := os.OpenFile(s.path(s.day), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		s.file, s.w = f, bufio.NewWriterSize(f, 32<<10)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = s.w.Write(append(raw, '\n'))
	return err
}

func (s *Store) count(e Event) {
	s.recent = append(s.recent, e)
	if len(s.recent) > recentMax+recentMax/4 {
		s.recent = append([]Event(nil), s.recent[len(s.recent)-recentMax:]...)
	}
	a := s.apps[e.App]
	if a == nil {
		a = &app{AppTotal: AppTotal{App: e.App, Name: e.Name}, hosts: map[string]*HostTotal{}}
		s.apps[e.App] = a
	}
	h := a.hosts[e.Dest()]
	if h == nil && len(a.hosts) < hostsPerApp {
		h = &HostTotal{Host: e.Dest()}
		a.hosts[e.Dest()] = h
	}
	a.Count++
	a.Last = e.Time
	if e.Category == "trackers" {
		a.Trackers++
	}
	if e.Action != "allow" {
		a.Blocked++
	}
	if h != nil {
		h.Count++
		h.Last, h.Category = e.Time, e.Category
		if e.Action != "allow" {
			h.Blocked++
		}
	}
	a.Hosts = len(a.hosts)
}

// Recent returns up to n events, newest first, optionally for one app.
func (s *Store) Recent(n int, appPath string) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Event{}
	for i := len(s.recent) - 1; i >= 0 && len(out) < n; i-- {
		if appPath == "" || s.recent[i].App == appPath {
			out = append(out, s.recent[i])
		}
	}
	return out
}

// Apps returns today's totals, busiest first.
func (s *Store) Apps() []AppTotal {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AppTotal, 0, len(s.apps))
	for _, a := range s.apps {
		out = append(out, a.AppTotal)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].App < out[j].App
	})
	return out
}

func (s *Store) Hosts(appPath string) []HostTotal {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []HostTotal{}
	if a := s.apps[appPath]; a != nil {
		for _, h := range a.hosts {
			out = append(out, *h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		return nil
	}
	return s.w.Flush()
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeFile()
}

func (s *Store) closeFile() error {
	if s.file == nil {
		return nil
	}
	err := errors.Join(s.w.Flush(), s.file.Close())
	s.file, s.w = nil, nil
	return err
}

// Prune deletes daily logs older than the retention period.
func (s *Store) Prune(days int) error {
	cutoff := s.now().AddDate(0, 0, -days).Format(time.DateOnly)
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		day, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if _, err := time.Parse(time.DateOnly, day); !ok || err != nil {
			continue // not one of our logs
		}
		if day < cutoff {
			errs = append(errs, os.Remove(filepath.Join(s.dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}
