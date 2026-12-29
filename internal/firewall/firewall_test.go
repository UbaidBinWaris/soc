package firewall

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/UbaidBinWaris/soc/internal/blocklist"
	"github.com/UbaidBinWaris/soc/internal/config"
	pb "github.com/UbaidBinWaris/soc/internal/osproto"
	"github.com/UbaidBinWaris/soc/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type rig struct {
	t       *testing.T
	s       *Server
	c       pb.UIClient
	prompts chan Prompt
}

func newRig(t *testing.T, mode config.Mode) *rig {
	t.Helper()
	t.Setenv("SOC_CONFIG_DIR", t.TempDir())
	data := t.TempDir()
	os.MkdirAll(filepath.Join(data, "lists", "trackers"), 0o700)
	os.WriteFile(filepath.Join(data, "lists", "trackers", "domains.txt"), []byte("0.0.0.0 ads.test\n"), 0o600)
	lists := blocklist.New(filepath.Join(data, "lists"))
	if err := lists.LoadAll(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(data, "events"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Mode, cfg.BlockTrackers = mode, true
	r := &rig{t: t, prompts: make(chan Prompt, 10)}
	r.s = New(cfg, st, lists, Hooks{Prompt: func(p Prompt) { r.prompts <- p }})

	sock := filepath.Join(t.TempDir(), "ui.sock")
	l, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go r.s.Serve(ctx, l)
	conn, err := grpc.NewClient("passthrough:///"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, a string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", a)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(); cancel(); st.Close() })
	r.c = pb.NewUIClient(conn)
	return r
}

func (r *rig) subscribe(unknown bool, existing ...*pb.Rule) string {
	r.t.Helper()
	raw, _ := json.Marshal(map[string]any{"DefaultAction": "allow", "InterceptUnknown": unknown, "Firewall": "nftables"})
	reply, err := r.c.Subscribe(context.Background(), &pb.ClientConfig{Config: string(raw), Rules: existing})
	if err != nil {
		r.t.Fatal(err)
	}
	var got map[string]any
	json.Unmarshal([]byte(reply.Config), &got)
	if got["Firewall"] != "nftables" {
		r.t.Error("daemon settings were lost in the reply")
	}
	return got["DefaultAction"].(string)
}

type daemon struct {
	t      *testing.T
	in     chan *pb.Notification
	closed chan struct{}
}

func (r *rig) connect() *daemon {
	r.t.Helper()
	stream, err := r.c.Notifications(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	stream.Send(&pb.NotificationReply{})
	d := &daemon{r.t, make(chan *pb.Notification, 64), make(chan struct{})}
	go func() {
		defer close(d.closed)
		for {
			n, err := stream.Recv()
			if err != nil {
				return
			}
			d.in <- n
		}
	}()
	return d
}

func (d *daemon) next(want pb.Action) map[string]*pb.Rule {
	d.t.Helper()
	select {
	case n := <-d.in:
		if n.Type != want {
			d.t.Fatalf("got %v, want %v", n.Type, want)
		}
		out := map[string]*pb.Rule{}
		for _, r := range n.Rules {
			if r.Operator == nil {
				d.t.Errorf("%s has no operator: the daemon would crash or reject it", r.Name)
			}
			out[r.Name] = r
		}
		return out
	case <-time.After(3 * time.Second):
		d.t.Fatalf("no %v arrived", want)
		return nil
	}
}

func (d *daemon) quiet() {
	d.t.Helper()
	select {
	case n := <-d.in:
		d.t.Fatalf("unexpected %v: %v", n.Type, n.Rules)
	case <-time.After(150 * time.Millisecond):
	}
}

func conn(app, host string) *pb.Connection {
	return &pb.Connection{Protocol: "tcp", ProcessPath: app, DstHost: host, DstIp: "203.0.113.7", DstPort: 443,
		ProcessArgs: []string{app, "--password=hunter2"}, ProcessEnv: map[string]string{"TOKEN": "hunter2"}}
}

func (r *rig) ask(app, host string) string {
	r.t.Helper()
	start := time.Now()
	reply, err := r.c.AskRule(context.Background(), conn(app, host))
	if err != nil {
		r.t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		r.t.Error("answer was slow: other apps would be held up")
	}
	if reply.Duration != "once" || !reply.Enabled || reply.Operator == nil {
		r.t.Errorf("reply would be stored or ignored by the daemon: %v", reply)
	}
	return reply.Action
}

func TestSyncSendsOnlyDifferencesAndKeepsForeignRules(t *testing.T) {
	r := newRig(t, config.Observe)
	theirs := &pb.Rule{Name: "allow-ssh", Operator: &pb.Operator{}}
	stale := &pb.Rule{Name: "400-soc-standard-old-00000000", Operator: &pb.Operator{}}
	if got := r.subscribe(false, theirs, stale); got != "allow" {
		t.Errorf("default action %s", got)
	}
	d := r.connect()
	first := d.next(pb.Action_CHANGE_RULE)
	if first["900-soc-observe"] == nil || first["200-soc-list-trackers"] == nil {
		t.Errorf("missing rules: %v", first)
	}
	gone := d.next(pb.Action_DELETE_RULE)
	if len(gone) != 1 || gone[stale.Name] == nil {
		t.Errorf("deleted %v", gone)
	}
	if err := r.s.SetLevel("/bin/app", config.Blocked); err != nil {
		t.Fatal(err)
	}
	if ch := d.next(pb.Action_CHANGE_RULE); len(ch) != 1 {
		t.Errorf("resent unchanged rules: %v", ch)
	}
	d.quiet()

	existing := []*pb.Rule{}
	existing = append(existing, r.s.set...)
	r.subscribe(false, existing...)
	r.connect().quiet()
}

func TestAskModeBlocksOnceThenHonoursTheAnswer(t *testing.T) {
	r := newRig(t, config.Ask)
	r.subscribe(true)
	d := r.connect()
	d.next(pb.Action_CHANGE_RULE)

	if got := r.ask("/bin/new", "api.test"); got != "deny" {
		t.Fatalf("unknown app got %s before an answer", got)
	}
	p := <-r.prompts
	if p.App != "/bin/new" || p.Host != "api.test" {
		t.Fatalf("prompt %+v", p)
	}
	r.ask("/bin/new", "api.test")
	if len(r.prompts) != 0 || r.s.Prompts()[0].Attempts != 2 {
		t.Error("a retry must not ask the same question twice")
	}
	if err := r.s.Answer(p.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if got := r.ask("/bin/new", "api.test"); got != "allow" {
		t.Errorf("after allowing: %s", got)
	}
	if got := r.ask("/bin/new", "other.test"); got != "deny" {
		t.Errorf("approval leaked to another destination: %s", got)
	}
	if err := r.s.Answer(p.ID, true, ""); err == nil {
		t.Error("a closed question was answered twice")
	}
	saved, err := config.Load()
	if err != nil || !saved.Hosts["/bin/new"]["api.test"] {
		t.Errorf("answer not saved: %+v %v", saved.Hosts, err)
	}
}

func TestAnsweringByLevelClosesAllQuestionsForTheApp(t *testing.T) {
	r := newRig(t, config.Ask)
	r.ask("/bin/new", "a.test")
	r.ask("/bin/new", "b.test")
	p := <-r.prompts
	if err := r.s.Answer(p.ID, true, config.Standard); err != nil {
		t.Fatal(err)
	}
	if n := len(r.s.Prompts()); n != 0 {
		t.Errorf("%d questions still open", n)
	}
	if got := r.ask("/bin/new", "x.ads.test"); got != "deny" {
		t.Errorf("tracker subdomain got %s", got)
	}
}

func TestModeChangeReconnectsOnlyWhenTheDefaultChanges(t *testing.T) {
	r := newRig(t, config.Observe)
	r.subscribe(true)
	d := r.connect()
	d.next(pb.Action_CHANGE_RULE)
	if err := r.s.SetMode(config.Lockdown); err != nil {
		t.Fatal(err)
	}
	if ch := d.next(pb.Action_CHANGE_RULE); ch["990-soc-lockdown"] == nil {
		t.Errorf("got %v", ch)
	}
	if rm := d.next(pb.Action_DELETE_RULE); rm["900-soc-observe"] == nil {
		t.Errorf("got %v", rm)
	}
	select {
	case <-d.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon was not asked to reconnect")
	}
	if got := r.subscribe(true); got != "deny" {
		t.Errorf("default in lockdown: %s", got)
	}
}

func TestAskModeDoesNotSilentlyBlockUnreportedTraffic(t *testing.T) {
	r := newRig(t, config.Ask)
	if got := r.subscribe(false); got != "allow" {
		t.Errorf("unreported traffic would vanish without a trace: %s", got)
	}
	if got := r.subscribe(true); got != "deny" {
		t.Errorf("got %s", got)
	}
}

func TestEventsAreLoggedWithoutSecrets(t *testing.T) {
	r := newRig(t, config.Observe)
	e := &pb.Event{Unixnano: time.Now().UnixNano(), Connection: conn("/bin/app", "X.Ads.test"), Rule: &pb.Rule{Name: "900-soc-observe", Action: "allow"}}
	reply, err := r.c.Ping(context.Background(), &pb.PingRequest{Id: 42, Stats: &pb.Statistics{DaemonVersion: "1.7.2", Events: []*pb.Event{e}}})
	if err != nil || reply.Id != 42 {
		t.Fatalf("%v %v", reply, err)
	}
	got := r.s.store.Recent(1, "")[0]
	if got.Category != "trackers" || got.Host != "x.ads.test" || got.Port != 443 {
		t.Errorf("event %+v", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "hunter2") {
		t.Error("a secret from the command line or environment was logged")
	}
	found := false
	for _, rule := range r.s.set {
		found = found || rule.Name == "201-soc-list-trackers-learned"
	}
	if !found {
		t.Error("tracker subdomain was not added to the learned blocklist")
	}
}

func TestListenRefusesToReplaceSomethingElse(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte("data"), 0o600)
	if _, err := Listen(p); err == nil {
		t.Error("replaced a regular file")
	}
	sock := filepath.Join(t.TempDir(), "s")
	l, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if info, _ := os.Stat(sock); info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v", info.Mode())
	}
	if _, err := Listen(sock); err == nil {
		t.Error("took over a socket that is in use")
	}
}

func TestBadInputIsRejected(t *testing.T) {
	r := newRig(t, config.Observe)
	yes := true
	for name, err := range map[string]error{
		"relative app": r.s.SetLevel("app", config.Full), "unclean app": r.s.SetLevel("/bin/../x", config.Full),
		"empty host": r.s.SetHost("/bin/a", " ", &yes), "url as host": r.s.SetHost("/bin/a", "https://x.test/", &yes),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Deleting a list rule makes the daemon hold every new connection on the
// machine for up to four seconds. Replacing it does not.
func TestListRulesAreSwitchedOffRatherThanDeleted(t *testing.T) {
	const name = "200-soc-list-trackers"
	trackers := func(r *rig, on bool) {
		t.Helper()
		if err := r.s.Update(func(c *config.Config) error { c.BlockTrackers = on; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	r := newRig(t, config.Observe)
	r.subscribe(false)
	d := r.connect()
	if first := d.next(pb.Action_CHANGE_RULE); first[name] == nil || !first[name].Enabled {
		t.Fatalf("tracker blocking did not start: %v", first[name])
	}

	trackers(r, false)
	off := d.next(pb.Action_CHANGE_RULE)
	if off[name] == nil || off[name].Enabled {
		t.Fatalf("rule was not switched off: %v", off[name])
	}
	if off[name].Operator.Data == "" || off[name].Operator.Type != "lists" {
		t.Errorf("the daemon needs the original operator: %v", off[name].Operator)
	}
	for n, rule := range off {
		if rule.Enabled {
			t.Errorf("%s was resent for no reason", n)
		}
	}
	d.quiet()

	r.s.Reload()
	d.quiet() // already off, so nothing to send

	// The daemon reports switched-off rules when it reconnects.
	r.subscribe(false, append(append([]*pb.Rule{}, r.s.set...), off[name])...)
	d = r.connect()
	d.quiet()

	trackers(r, true)
	if on := d.next(pb.Action_CHANGE_RULE); on[name] == nil || !on[name].Enabled {
		t.Errorf("tracker blocking did not come back: %v", on[name])
	}
	d.quiet()
}
