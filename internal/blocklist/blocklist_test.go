package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestParseAcceptsHostsAndPlainListsOnly(t *testing.T) {
	in := "# note\n127.0.0.1\tA.Evil.test\r\n0.0.0.0 b.test # why\nplain.test\n\n0.0.0.0 localhost\n0.0.0.0 0.0.0.0\n10.0.0.1\n<html>\nbad..test\n0.0.0.0 x.test\n"
	var got []string
	if err := parse(strings.NewReader(in), func(d string) { got = append(got, d) }); err != nil {
		t.Fatal(err)
	}
	if want := "a.evil.test b.test plain.test x.test"; strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}

func TestFailedUpdateKeepsTheOldList(t *testing.T) {
	body, status := "0.0.0.0 evil.test\n", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	old := Sources
	Sources = map[string][]string{"malware": {srv.URL}}
	defer func() { Sources = old }()

	s := New(t.TempDir())
	if s.Available("malware") != "" {
		t.Fatal("a missing list must not be offered to the daemon")
	}
	if n, err := s.Update(context.Background(), "malware"); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, bad := range []struct {
		body   string
		status int
	}{{"", 200}, {"<html>captive portal</html>", 200}, {"0.0.0.0 other.test", 500}} {
		body, status = bad.body, bad.status
		if _, err := s.Update(context.Background(), "malware"); err == nil {
			t.Errorf("%+v should have failed", bad)
		}
		if !s.Contains(s.Dir("malware"), "evil.test") {
			t.Errorf("%+v removed protection from memory", bad)
		}
	}
	raw, _ := os.ReadFile(s.file("malware"))
	if string(raw) != "0.0.0.0 evil.test\n" {
		t.Errorf("file changed: %q", raw)
	}
	fresh := New(s.dir)
	if err := fresh.LoadAll(); err != nil || !fresh.Contains(fresh.Dir("malware"), "evil.test") {
		t.Errorf("list not reloaded from disk: %v", err)
	}
}

func TestSubdomainsOfListedDomainsAreCaughtAndLearned(t *testing.T) {
	s := New(t.TempDir())
	if err := writeHosts(s.file("trackers"), map[string]struct{}{"ads.test": {}}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadAll(); err != nil {
		t.Fatal(err)
	}
	dir := s.Dir("trackers")
	for host, want := range map[string]bool{"ads.test": true, "a.b.ads.test": true, "bads.test": false, "test": false, "ok.test": false} {
		if got := s.Contains(dir, host); got != want {
			t.Errorf("%s: got %v", host, got)
		}
	}
	for _, step := range []struct {
		host  string
		first bool
	}{{"ok.test", false}, {"ads.test", false}, {"x.ads.test", true}, {"x.ads.test", false}, {"y.ads.test", false}} {
		if first, err := s.Learn("trackers", step.host); err != nil || first != step.first {
			t.Errorf("%s: first=%v err=%v", step.host, first, err)
		}
	}
	fresh := New(s.dir)
	fresh.LoadAll()
	if n := len(fresh.learned["trackers"]); n != 2 {
		t.Errorf("learned %d names after reload, want 2", n)
	}
}

func TestCorePatternMatchesSubdomainsOnly(t *testing.T) {
	s := New(t.TempDir())
	if err := s.WriteCore(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.CoreDir() + "/pattern.txt")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(strings.TrimSpace(string(raw)))
	for host, want := range map[string]bool{
		"www.google-analytics.com": true, "google-analytics.com": true, "notgoogle-analytics.com": false,
		"google-analytics.com.evil.test": false, "google.com": false, "microsoft.com": false,
	} {
		if re.MatchString(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}
