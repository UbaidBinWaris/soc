package inspect

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReportsAreMergedAndPrivate(t *testing.T) {
	t.Setenv("SOC_DATA_DIR", t.TempDir())
	first := &Session{App: "/usr/bin/a", Started: time.Now().Add(-time.Hour), Hosts: map[string]*Host{
		"x.test": {Requests: 1, Closed: "refused"},
		"y.test": {Requests: 2, Found: map[string][]string{"Email": {"body"}}},
	}}
	second := &Session{App: "/usr/bin/a", Started: time.Now(), Hosts: map[string]*Host{
		"x.test": {Requests: 1, Found: map[string][]string{"Name": {"address"}}},
		"y.test": {Requests: 3, Unencrypted: true, Found: map[string][]string{"Email": {"address", "body"}}},
	}}
	other := &Session{App: "/usr/bin/b", Started: time.Now()}
	for _, s := range []*Session{first, second, other} {
		if err := s.save(); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Reports("a")
	if err != nil || len(got) != 2 || !got[0].Started.After(got[1].Started) {
		t.Fatalf("got %d reports, %v", len(got), err)
	}
	m := Merge(got)
	if y := m["y.test"]; y.Requests != 5 || !y.Unencrypted || len(y.Found["Email"]) != 2 {
		t.Errorf("y.test merged into %+v", y)
	}
	if m["x.test"].Closed != "" {
		t.Error("a site that was opened once is still shown as not opened")
	}
	filepath.Walk(dir(), func(p string, info os.FileInfo, _ error) error {
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s can be read by other users", p)
		}
		return nil
	})
}

func TestEachKindOfProgramIsRoutedThroughTheProxy(t *testing.T) {
	t.Setenv("SOC_DATA_DIR", t.TempDir())
	tmp, ca := t.TempDir(), t.TempDir()
	cert := filepath.Join(ca, "mitmproxy-ca-cert.pem")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
		"-subj", "/CN=test", "-keyout", filepath.Join(ca, "key"), "-out", cert).CombinedOutput(); err != nil {
		t.Skipf("openssl: %v %s", err, out)
	}
	args, env, err := route("/usr/bin/curl", []string{"https://a.test"}, tmp, ca, 4321)
	if err != nil || !slices.Equal(args, []string{"https://a.test"}) || !slices.Contains(env, "https_proxy=http://127.0.0.1:4321") {
		t.Errorf("curl: %v %v", args, err)
	}
	args, _, err = route("/usr/bin/chromium", []string{"https://a.test"}, tmp, ca, 4321)
	line := strings.Join(args, " ")
	if err != nil || !strings.Contains(line, "--proxy-server=http://127.0.0.1:4321") || !strings.Contains(line, "--user-data-dir=") || args[len(args)-1] != "https://a.test" {
		t.Errorf("chromium: %v %v", args, err)
	}
	if strings.Contains(line, "--ignore-certificate-errors ") {
		t.Error("the browser would accept any certificate, not only ours")
	}
	args, _, err = route("/usr/bin/chromium", []string{"--user-data-dir=/x"}, tmp, ca, 4321)
	if err != nil || strings.Count(strings.Join(args, " "), "--user-data-dir") != 1 {
		t.Errorf("the user's own profile was overridden: %v %v", args, err)
	}
}
