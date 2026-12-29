// Package inspect runs one program behind a local proxy that opens its HTTPS
// traffic and records which kinds of personal data go where.
//
// The proxy's certificate is given to that program only. It is never added to
// the system's trusted certificates, so nothing else on the machine changes.
package inspect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/UbaidBinWaris/soc/internal/config"
)

const (
	proxyPackage = "mitmproxy==12.3.2"
	systemCerts  = "/etc/ssl/certs/ca-certificates.crt"
)

//go:embed scan.py addon.py
var scripts embed.FS

// Host is what one site received during a session.
type Host struct {
	Requests    int                 `json:"requests"`
	Sent        int64               `json:"sent"`
	Found       map[string][]string `json:"found"`            // kind of data -> where it was
	Closed      string              `json:"closed,omitempty"` // why it was not opened: private or refused
	Unencrypted bool                `json:"unencrypted,omitempty"`
}

type Session struct {
	App     string           `json:"app"`
	Started time.Time        `json:"started"`
	Hosts   map[string]*Host `json:"hosts"`
}

type state struct {
	Port    int              `json:"port"`
	Clients int              `json:"clients"`
	Hosts   map[string]*Host `json:"hosts"`
}

type settings struct {
	Personal  map[string][]string `json:"personal"`
	Exact     map[string][]string `json:"exact"`
	NeverOpen []string            `json:"never_open"`
}

func dir() string { return filepath.Join(config.DataDir(), "inspect") }

// PersonalFile lists the user's own details to look for.
func PersonalFile() string { return filepath.Join(config.Dir(), "personal.json") }

// personal reads the user's details, creating an empty form the first time.
func personal() (s settings, empty bool, err error) {
	s = settings{Personal: map[string][]string{}, Exact: map[string][]string{}, NeverOpen: []string{}}
	form := map[string][]string{}
	raw, err := os.ReadFile(PersonalFile())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		raw = []byte(`{
  "Email": [],
  "Phone": [],
  "Name": [],
  "Home address": [],
  "ID card number": [],
  "never_open": []
}
`)
		if err := errors.Join(os.MkdirAll(config.Dir(), 0o700), os.WriteFile(PersonalFile(), raw, 0o600)); err != nil {
			return s, false, err
		}
	case err != nil:
		return s, false, err
	}
	if err := json.Unmarshal(raw, &form); err != nil {
		return s, false, fmt.Errorf("%s: %w", PersonalFile(), err)
	}
	empty = true
	for label, values := range form {
		if label == "never_open" {
			s.NeverOpen = append(s.NeverOpen, values...)
			continue
		}
		s.Personal[label] = values
		empty = empty && len(values) == 0
	}
	addMachine(&s)
	return s, empty, nil
}

// addMachine adds details that identify this computer.
func addMachine(s *settings) {
	if id, err := os.ReadFile("/etc/machine-id"); err == nil {
		s.Personal["Computer ID"] = []string{strings.TrimSpace(string(id))}
	}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if len(i.HardwareAddr) == 6 && i.Flags&net.FlagUp != 0 && i.HardwareAddr[0]&2 == 0 { // skips virtual ones
			mac := i.HardwareAddr.String()
			s.Personal["Network card address"] = append(s.Personal["Network card address"], mac, strings.ReplaceAll(mac, ":", "-"))
			s.Exact["Network card address"] = append(s.Exact["Network card address"], strings.ReplaceAll(mac, ":", ""))
		}
	}
	if u, err := user.Current(); err == nil {
		s.Exact["User name"] = []string{u.Username}
		if len(u.HomeDir) > 6 {
			s.Personal["User name in a file path"] = []string{u.HomeDir + "/"}
		}
	}
	if h, err := os.Hostname(); err == nil {
		s.Exact["Computer name"] = []string{h}
	}
}

// Run starts the program behind the proxy, waits for it, and saves a report.
func Run(ctx context.Context, command []string, note func(string)) (*Session, error) {
	exe, err := exec.LookPath(command[0])
	if err != nil {
		return nil, err
	}
	conf, empty, err := personal()
	if err != nil {
		return nil, err
	}
	if empty {
		note("Add your email, phone and name to " + PersonalFile() + " to spot them too. The file stays on this computer.")
	}
	ca := filepath.Join(dir(), "certificate")
	if err := os.MkdirAll(ca, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(os.Getenv("XDG_RUNTIME_DIR"), "soc-inspect-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	proxy, st, err := startProxy(ctx, tmp, ca, conf, note)
	if err != nil {
		return nil, err
	}
	defer proxy.stop()

	args, env, err := route(exe, command[1:], tmp, ca, st.Port)
	if err != nil {
		return nil, err
	}
	s := &Session{App: exe, Started: time.Now()}
	app := exec.CommandContext(ctx, exe, args...)
	app.Env = append(os.Environ(), env...)
	app.Stdin, app.Stdout, app.Stderr = os.Stdin, os.Stdout, os.Stderr
	app.Cancel = func() error { return app.Process.Signal(syscall.SIGTERM) }
	app.WaitDelay = 5 * time.Second
	runErr := app.Run()
	var exit *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exit) && ctx.Err() == nil {
		return nil, runErr
	}
	// Some programs hand over to a background process and return at once.
	for quiet := 0; quiet < 4 && ctx.Err() == nil && proxy.alive(); time.Sleep(500 * time.Millisecond) {
		if now, err := proxy.state(); err == nil && now.Clients > 0 {
			quiet = 0
		} else {
			quiet++
		}
	}
	proxy.stop()
	last, err := proxy.state()
	if err != nil {
		return nil, err
	}
	s.Hosts = last.Hosts
	return s, s.save()
}

type proxyProcess struct {
	cmd  *exec.Cmd
	file string
	done chan struct{}
}

func startProxy(ctx context.Context, tmp, ca string, conf settings, note func(string)) (*proxyProcess, *state, error) {
	raw, err := json.Marshal(conf)
	if err != nil {
		return nil, nil, err
	}
	errs := []error{os.WriteFile(filepath.Join(tmp, "settings.json"), raw, 0o600)}
	for _, name := range []string{"scan.py", "addon.py"} {
		text, err := scripts.ReadFile(name)
		errs = append(errs, err, os.WriteFile(filepath.Join(tmp, name), text, 0o600))
	}
	log, err := os.OpenFile(filepath.Join(dir(), "proxy.log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err := errors.Join(append(errs, err)...); err != nil {
		return nil, nil, err
	}
	defer log.Close()

	args := []string{"--listen-host", "127.0.0.1", "--listen-port", "0", "--set", "confdir=" + ca,
		"--set", "stream_large_bodies=5m", "--set", "connection_strategy=lazy",
		"--set", "flow_detail=0", "--set", "termlog_verbosity=warn", "-s", filepath.Join(tmp, "addon.py")}
	name := "mitmdump"
	if _, err := exec.LookPath(name); err != nil {
		if _, err := exec.LookPath("uvx"); err != nil {
			return nil, nil, errors.New("mitmproxy is missing. On Arch: sudo pacman -S mitmproxy")
		}
		name, args = "uvx", append([]string{"--quiet", "--from", proxyPackage, "mitmdump"}, args...)
	}
	p := &proxyProcess{cmd: exec.Command(name, args...), file: filepath.Join(tmp, "state.json"), done: make(chan struct{})}
	p.cmd.Env = append(os.Environ(), "SOC_INSPECT_SETTINGS="+filepath.Join(tmp, "settings.json"), "SOC_INSPECT_STATE="+p.file, "PYTHONDONTWRITEBYTECODE=1")
	p.cmd.Stdout, p.cmd.Stderr = log, log
	// Its own group, so Ctrl+C reaches the program first and the report survives.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := p.cmd.Start(); err != nil {
		return nil, nil, err
	}
	go func() { p.cmd.Wait(); close(p.done) }()
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if st, err := p.state(); err == nil && st.Port != 0 {
			return p, st, nil
		}
		if d := time.Since(start); d > 90*time.Second || ctx.Err() != nil || !p.alive() {
			p.stop()
			text, _ := os.ReadFile(log.Name())
			return nil, nil, fmt.Errorf("the inspection proxy did not start: %s", strings.TrimSpace(string(text)))
		} else if d > 3*time.Second && d < 3100*time.Millisecond {
			note("Preparing the inspection proxy. The first time, this downloads it.")
		}
	}
}

func (p *proxyProcess) alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *proxyProcess) stop() {
	if !p.alive() {
		return
	}
	syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		<-p.done
	}
}

func (p *proxyProcess) state() (*state, error) {
	raw, err := os.ReadFile(p.file)
	if err != nil {
		return nil, err
	}
	st := &state{}
	return st, json.Unmarshal(raw, st)
}

var (
	chromiumNames = regexp.MustCompile(`^(google-chrome.*|chrom(e|ium)|brave.*|vivaldi.*|opera.*|microsoft-edge.*|code|codium|cursor|slack|discord|spotify|signal-desktop|obsidian|teams.*)$`)
	firefoxNames  = regexp.MustCompile(`^(firefox.*|librewolf|zen.*)$`)
)

// route returns the arguments and environment that send a program through the
// proxy and make it accept the proxy's certificate.
func route(exe string, args []string, tmp, ca string, port int) ([]string, []string, error) {
	certFile := filepath.Join(ca, "mitmproxy-ca-cert.pem")
	cert, err := os.ReadFile(certFile)
	if err != nil {
		return nil, nil, err
	}
	system, err := os.ReadFile(systemCerts)
	if err != nil {
		return nil, nil, err
	}
	bundle := filepath.Join(tmp, "certificates.pem")
	if err := os.WriteFile(bundle, append(append(system, '\n'), cert...), 0o600); err != nil {
		return nil, nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	env := []string{"NODE_EXTRA_CA_CERTS=" + certFile, "NODE_USE_ENV_PROXY=1", "NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1"}
	for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		env = append(env, n+"=http://"+addr, strings.ToLower(n)+"=http://"+addr)
	}
	for _, n := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "GIT_SSL_CAINFO", "CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT"} {
		env = append(env, n+"="+bundle)
	}

	base := filepath.Base(exe)
	profile := filepath.Join(dir(), "profiles", base)
	switch {
	case chromiumNames.MatchString(base) || isElectron(exe):
		block, _ := pem.Decode(cert)
		if block == nil {
			return nil, nil, fmt.Errorf("%s is damaged; delete %s and try again", certFile, ca)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		key := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
		flags := []string{"--proxy-server=http://" + addr, "--ignore-certificate-errors-spki-list=" + base64.StdEncoding.EncodeToString(key[:])}
		if !slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--user-data-dir") }) {
			// Without its own profile the program hands over to a copy that is
			// already running, which is not behind the proxy.
			flags = append(flags, "--user-data-dir="+profile, "--no-first-run")
		}
		return append(flags, args...), env, os.MkdirAll(profile, 0o700)
	case firefoxNames.MatchString(base):
		if err := firefoxProfile(profile, certFile, port); err != nil {
			return nil, nil, err
		}
		return append([]string{"--no-remote", "--profile", profile}, args...), env, nil
	}
	return args, env, nil
}

func isElectron(exe string) bool {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(filepath.Dir(real), "chrome_100_percent.pak"))
	return err == nil
}

func firefoxProfile(profile, certFile string, port int) error {
	if err := os.MkdirAll(profile, 0o700); err != nil {
		return err
	}
	prefs := fmt.Sprintf(`user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", %d);
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", %d);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);
`, port, port)
	if err := os.WriteFile(filepath.Join(profile, "user.js"), []byte(prefs), 0o600); err != nil {
		return err
	}
	db := "sql:" + profile
	if _, err := os.Stat(filepath.Join(profile, "cert9.db")); errors.Is(err, fs.ErrNotExist) {
		if out, err := exec.Command("certutil", "-N", "-d", db, "--empty-password").CombinedOutput(); err != nil {
			return fmt.Errorf("could not prepare the Firefox profile (is nss installed?): %w %s", err, out)
		}
	}
	if out, err := exec.Command("certutil", "-A", "-d", db, "-n", "soc inspection", "-t", "C,,", "-i", certFile).CombinedOutput(); err != nil {
		return fmt.Errorf("could not prepare the Firefox profile: %w %s", err, out)
	}
	return nil
}

func (s *Session) save() error {
	raw, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	folder := filepath.Join(dir(), "reports")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(folder, s.Started.Format("2006-01-02T150405")+"-"+filepath.Base(s.App)+".json"), raw, 0o600)
}

// Merge adds sessions of one program together.
func Merge(sessions []*Session) map[string]*Host {
	out := map[string]*Host{}
	for _, s := range sessions {
		for name, h := range s.Hosts {
			m := out[name]
			if m == nil {
				m = &Host{Found: map[string][]string{}, Closed: h.Closed}
				out[name] = m
			}
			m.Requests += h.Requests
			m.Sent += h.Sent
			m.Unencrypted = m.Unencrypted || h.Unencrypted
			if h.Closed == "" {
				m.Closed = "" // it was opened at least once
			}
			for kind, places := range h.Found {
				for _, p := range places {
					if !slices.Contains(m.Found[kind], p) {
						m.Found[kind] = append(m.Found[kind], p)
					}
				}
			}
		}
	}
	return out
}

// Reports returns the saved sessions, newest first. An empty name means all.
func Reports(app string) ([]*Session, error) {
	files, err := filepath.Glob(filepath.Join(dir(), "reports", "*.json"))
	if err != nil {
		return nil, err
	}
	var out []*Session
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		s := &Session{}
		if err := json.Unmarshal(raw, s); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if app == "" || s.App == app || filepath.Base(s.App) == app {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out, nil
}
