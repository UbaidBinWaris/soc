package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ev(app, host, action, cat string) Event {
	return Event{Time: time.Now(), App: app, Name: filepath.Base(app), Host: host, IP: "203.0.113.1", Port: 443, Action: action, Category: cat}
}

func TestTotalsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Event{
		ev("/bin/a", "x.test", "allow", ""), ev("/bin/a", "ads.test", "deny", "trackers"),
		ev("/bin/a", "x.test", "allow", ""), ev("/bin/b", "", "allow", ""),
	} {
		if err := s.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(s.path(s.day), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"time":"2026-`) // truncated by a power cut
	f.Close()

	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := s.Apps()[0]
	if a.App != "/bin/a" || a.Count != 3 || a.Blocked != 1 || a.Trackers != 1 || a.Hosts != 2 {
		t.Errorf("wrong totals: %+v", a)
	}
	if h := s.Hosts("/bin/a")[0]; h.Host != "x.test" || h.Count != 2 {
		t.Errorf("wrong host totals: %+v", h)
	}
	if h := s.Hosts("/bin/b"); h[0].Host != "203.0.113.1" {
		t.Errorf("address should be used when the name is unknown: %+v", h)
	}
	if r := s.Recent(1, "/bin/a"); len(r) != 1 || r[0].Host != "x.test" {
		t.Errorf("recent should be newest first: %+v", r)
	}
	if info, _ := os.Stat(s.path(s.day)); info.Mode().Perm() != 0o600 {
		t.Errorf("log is readable by others: %v", info.Mode())
	}
}

func TestNewDayStartsFreshTotals(t *testing.T) {
	s, _ := Open(t.TempDir())
	s.Add(ev("/bin/a", "x.test", "allow", ""))
	s.now = func() time.Time { return time.Now().AddDate(0, 0, 1) }
	s.Add(ev("/bin/b", "x.test", "allow", ""))
	if apps := s.Apps(); len(apps) != 1 || apps[0].App != "/bin/b" {
		t.Errorf("got %+v", apps)
	}
}

func TestPruneOnlyDeletesOldLogs(t *testing.T) {
	s, _ := Open(t.TempDir())
	keep := []string{time.Now().Format(time.DateOnly) + ".jsonl", "2020-notes.jsonl", "2020-01-01.txt"}
	for _, n := range append(keep, "2020-01-01.jsonl") {
		os.WriteFile(filepath.Join(s.dir, n), nil, 0o600)
	}
	if err := s.Prune(14); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "2020-01-01.jsonl")); err == nil {
		t.Error("old log kept")
	}
	for _, n := range keep {
		if _, err := os.Stat(filepath.Join(s.dir, n)); err != nil {
			t.Errorf("%s was deleted", n)
		}
	}
}
