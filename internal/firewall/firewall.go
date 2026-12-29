// Package firewall takes the place of opensnitch-ui: the root daemon connects
// here, reports every connection, and receives the user's policy.
package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/UbaidBinWaris/soc/internal/blocklist"
	"github.com/UbaidBinWaris/soc/internal/config"
	pb "github.com/UbaidBinWaris/soc/internal/osproto"
	"github.com/UbaidBinWaris/soc/internal/rules"
	"github.com/UbaidBinWaris/soc/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const (
	promptTTL  = 10 * time.Minute
	maxPrompts = 50
	resolver   = "/usr/lib/systemd/systemd-resolved"
)

// Prompt is a question for the user. The connection is blocked while it is
// open; Linux retries the first packet for over a minute, so an answer in that
// time lets the original connection succeed.
type Prompt struct {
	ID       string    `json:"id"`
	App      string    `json:"app"`
	Name     string    `json:"name"`
	Host     string    `json:"host"`
	Port     uint32    `json:"port"`
	Proto    string    `json:"proto"`
	Category string    `json:"category,omitempty"`
	Attempts int       `json:"attempts"`
	Created  time.Time `json:"created"`
}

type Status struct {
	Connected   bool        `json:"connected"`
	Version     string      `json:"version"`
	Mode        config.Mode `json:"mode"`
	Rules       int         `json:"rules"`
	Connections int         `json:"connections"` // today
	Blocked     int         `json:"blocked"`     // today
	Prompts     int         `json:"prompts"`
	LastError   string      `json:"last_error,omitempty"`
}

// Hooks are called without locks held.
type Hooks struct {
	Prompt  func(Prompt)
	Changed func()
}

type session struct {
	send    chan *pb.Notification
	restart chan struct{}
	once    sync.Once
}

func (s *session) end() { s.once.Do(func() { close(s.restart) }) }

type Server struct {
	pb.UnimplementedUIServer
	store *store.Store
	lists *blocklist.Store
	hooks Hooks

	mu      sync.Mutex
	cfg     config.Config
	set     []*pb.Rule
	pushed  map[string]*pb.Rule // rules the daemon holds
	prompts map[string]*Prompt
	live    *session
	status  Status
	nextID  uint64
	unknown bool // the daemon reports traffic it cannot match to an app
}

func New(cfg config.Config, st *store.Store, lists *blocklist.Store, hooks Hooks) *Server {
	s := &Server{store: st, lists: lists, hooks: hooks, cfg: cfg.Clone(), prompts: map[string]*Prompt{}, pushed: map[string]*pb.Rule{}}
	s.rebuild()
	return s
}

func (s *Server) rebuild() {
	l := rules.Lists{
		Malware: s.lists.Available("malware"), MalwareLearned: s.lists.LearnedDir("malware"),
		Trackers: s.lists.Available("trackers"), TrackersLearned: s.lists.LearnedDir("trackers"),
	}
	if l.Trackers != "" {
		l.TrackersCore = s.lists.CoreDir()
	}
	s.set = rules.Build(s.cfg, l)
}

// Serve runs until the context ends.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	g := grpc.NewServer(grpc.MaxRecvMsgSize(32 << 20))
	pb.RegisterUIServer(g, s)
	go func() { <-ctx.Done(); g.Stop() }()
	if err := g.Serve(l); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// --- calls made by the daemon ---

func (s *Server) Ping(_ context.Context, r *pb.PingRequest) (*pb.PingReply, error) {
	if st := r.GetStats(); st != nil {
		s.mu.Lock()
		s.status.Version = st.DaemonVersion
		s.mu.Unlock()
		for _, e := range st.Events {
			s.record(e)
		}
	}
	return &pb.PingReply{Id: r.GetId()}, nil
}

func (s *Server) record(e *pb.Event) {
	c := e.GetConnection()
	if c == nil {
		return
	}
	ev := store.Event{
		Time: time.Unix(0, e.Unixnano), App: c.ProcessPath, Name: DisplayName(c), PID: c.ProcessId, UID: c.UserId,
		Proto: c.Protocol, Host: strings.ToLower(c.DstHost), IP: c.DstIp, Port: c.DstPort,
		Action: e.GetRule().GetAction(), Rule: e.GetRule().GetName(), Category: s.category(c.DstHost),
	}
	if ev.App == resolver && ev.Category == "trackers" {
		ev.Category = "" // looking a name up for another app is not tracking
	}
	if err := s.store.Add(ev); err != nil {
		slog.Error("could not write the connection log", "err", err)
	}
	if ev.Category == "" {
		return
	}
	first, err := s.lists.Learn(ev.Category, ev.Host)
	if err != nil {
		slog.Error("could not save a learned domain", "err", err)
	}
	if first {
		s.Reload()
	}
}

func (s *Server) category(host string) string {
	host = strings.ToLower(host)
	for _, c := range []string{"malware", "trackers"} {
		if host != "" && s.lists.Contains(s.lists.Dir(c), host) {
			return c
		}
	}
	return ""
}

// AskRule must answer at once: while the daemon waits for one answer it
// applies the default action to every other undecided connection.
func (s *Server) AskRule(_ context.Context, c *pb.Connection) (*pb.Rule, error) {
	s.mu.Lock()
	r := rules.Evaluate(s.set, c, s.lists.Contains)
	mode := s.cfg.Mode
	var fresh *Prompt
	action, name := rules.Deny, "soc-waiting-for-answer"
	switch {
	case r != nil:
		action, name = r.Action, r.Name
	case mode == config.Observe:
		action, name = rules.Allow, "900-soc-observe"
	case mode == config.Ask:
		fresh = s.prompt(c)
	}
	s.mu.Unlock()
	if fresh != nil && s.hooks.Prompt != nil {
		s.hooks.Prompt(*fresh)
	}
	return &pb.Rule{
		Name: name, Enabled: true, Action: action, Duration: "once",
		Operator: &pb.Operator{Type: "simple", Operand: "true"},
	}, nil
}

// prompt returns a new prompt, or nil if this question is already open.
func (s *Server) prompt(c *pb.Connection) *Prompt {
	for id, p := range s.prompts {
		if time.Since(p.Created) > promptTTL {
			delete(s.prompts, id)
		}
	}
	target := strings.ToLower(rules.Target(c))
	for _, p := range s.prompts {
		if p.App == c.ProcessPath && p.Host == target {
			p.Attempts++
			return nil
		}
	}
	if len(s.prompts) >= maxPrompts {
		return nil
	}
	s.nextID++
	p := &Prompt{
		ID: fmt.Sprint(s.nextID), App: c.ProcessPath, Name: DisplayName(c), Host: target, Port: c.DstPort,
		Proto: c.Protocol, Category: s.category(c.DstHost), Attempts: 1, Created: time.Now(),
	}
	s.prompts[p.ID] = p
	copied := *p
	return &copied
}

// Subscribe tells the daemon what to do with traffic no rule covers.
func (s *Server) Subscribe(_ context.Context, r *pb.ClientConfig) (*pb.ClientConfig, error) {
	var node map[string]any
	if err := json.Unmarshal([]byte(r.Config), &node); err != nil {
		return nil, fmt.Errorf("daemon sent an unreadable configuration: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unknown, _ = node["InterceptUnknown"].(bool)
	node["DefaultAction"] = s.defaultAction()
	raw, err := json.Marshal(node)
	if err != nil {
		return nil, err
	}
	s.pushed = map[string]*pb.Rule{}
	for _, rule := range r.Rules {
		s.pushed[rule.Name] = rule
	}
	return &pb.ClientConfig{Id: r.Id, Name: r.Name, Version: r.Version, Config: string(raw), LogLevel: r.LogLevel}, nil
}

// defaultAction also covers traffic the daemon cannot match to an app. If it
// does not report that traffic, blocking it in ask mode would fail silently.
func (s *Server) defaultAction() string {
	if s.cfg.Mode == config.Lockdown || s.cfg.Mode == config.Ask && s.unknown {
		return rules.Deny
	}
	return rules.Allow
}

func (s *Server) Notifications(stream pb.UI_NotificationsServer) error {
	me := &session{send: make(chan *pb.Notification, 256), restart: make(chan struct{})}
	s.mu.Lock()
	if s.live != nil {
		s.live.end()
	}
	s.live = me
	s.status.Connected, s.status.LastError = true, ""
	s.sync()
	s.mu.Unlock()
	s.changed()
	slog.Info("firewall connected")

	defer func() {
		s.mu.Lock()
		if s.live == me {
			s.live, s.status.Connected = nil, false
		}
		s.mu.Unlock()
		s.changed()
		slog.Info("firewall disconnected")
	}()

	failed := make(chan error, 1)
	go func() {
		for {
			r, err := stream.Recv()
			if err != nil {
				failed <- err
				return
			}
			if r.Code == pb.NotificationReplyCode_ERROR {
				slog.Error("firewall rejected a change", "err", r.Data)
				s.mu.Lock()
				s.status.LastError = r.Data
				s.mu.Unlock()
				s.changed()
			}
		}
	}()
	for {
		select {
		case n := <-me.send:
			if err := stream.Send(n); err != nil {
				return err
			}
		case <-me.restart:
			for len(me.send) > 0 {
				if err := stream.Send(<-me.send); err != nil {
					return err
				}
			}
			return nil
		case err := <-failed:
			if err == io.EOF {
				return nil
			}
			return err
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

func (s *Server) PostAlert(_ context.Context, a *pb.Alert) (*pb.MsgResponse, error) {
	if t := a.GetText(); t != "" {
		slog.Warn("firewall alert", "text", t)
	}
	return &pb.MsgResponse{Id: a.GetId()}, nil
}

// --- policy changes ---

// sync sends only the difference between the daemon's rules and the policy.
// New rules go first, so there is no moment without protection.
//
// List rules are switched off instead of deleted. The daemon deletes a rule
// while holding the lock that every new connection needs, and a list rule can
// take four seconds to stop. Replacing one waits without the lock.
func (s *Server) sync() {
	if s.live == nil {
		return
	}
	want := make(map[string]bool, len(s.set))
	var change, remove []*pb.Rule
	for _, r := range s.set {
		want[r.Name] = true
		if old := s.pushed[r.Name]; old == nil || fingerprint(old) != fingerprint(r) {
			change = append(change, r)
		}
	}
	for name, old := range s.pushed {
		switch {
		case want[name] || !rules.Owned(name):
		case !rules.IsList(old):
			remove = append(remove, &pb.Rule{Name: name, Operator: &pb.Operator{Type: "simple", Operand: "true"}})
		case old.Enabled:
			off := proto.Clone(old).(*pb.Rule)
			off.Enabled = false
			change = append(change, off)
		}
	}
	sort.Slice(change, func(i, j int) bool { return change[i].Name < change[j].Name })
	sort.Slice(remove, func(i, j int) bool { return remove[i].Name < remove[j].Name })
	s.notify(pb.Action_CHANGE_RULE, change)
	s.notify(pb.Action_DELETE_RULE, remove)
	for _, r := range change {
		s.pushed[r.Name] = r
	}
	for _, r := range remove {
		delete(s.pushed, r.Name)
	}
}

func (s *Server) notify(action pb.Action, rs []*pb.Rule) {
	if len(rs) == 0 {
		return
	}
	s.nextID++
	select {
	case s.live.send <- &pb.Notification{Id: s.nextID, Type: action, Rules: rs}:
	default:
		// A full queue means the daemon stopped reading: reconnect and resync.
		s.live.end()
	}
}

func fingerprint(r *pb.Rule) string {
	var b strings.Builder
	fmt.Fprint(&b, r.Action, r.Duration, r.Enabled, r.Precedence, r.Nolog)
	var walk func(*pb.Operator)
	walk = func(o *pb.Operator) {
		fmt.Fprintf(&b, "|%s,%s,%s,%t", o.GetType(), o.GetOperand(), o.GetData(), o.GetSensitive())
		for _, sub := range o.GetList() {
			walk(sub)
		}
	}
	walk(r.Operator)
	return b.String()
}

// Update changes the policy, saves it, and pushes it to the daemon.
func (s *Server) Update(edit func(*config.Config) error) error {
	s.mu.Lock()
	next := s.cfg.Clone()
	if err := edit(&next); err != nil {
		s.mu.Unlock()
		return err
	}
	if err := next.Save(); err != nil {
		s.mu.Unlock()
		return err
	}
	before := s.defaultAction()
	s.cfg = next
	s.rebuild()
	s.sync()
	s.dropAnswered()
	if s.live != nil && s.defaultAction() != before {
		s.live.end() // the daemon only learns the default when it reconnects
	}
	s.mu.Unlock()
	s.changed()
	return nil
}

// Reload re-reads the blocklists after a download.
func (s *Server) Reload() {
	s.mu.Lock()
	s.rebuild()
	s.sync()
	s.mu.Unlock()
	s.changed()
}

func (s *Server) dropAnswered() {
	for id, p := range s.prompts {
		c := &pb.Connection{ProcessPath: p.App}
		if net.ParseIP(p.Host) != nil {
			c.DstIp = p.Host
		} else {
			c.DstHost = p.Host
		}
		if rules.Evaluate(s.set, c, s.lists.Contains) != nil {
			delete(s.prompts, id)
		}
	}
}

// Answer resolves a prompt: for this destination only, or by app level.
func (s *Server) Answer(id string, allow bool, level config.Level) error {
	s.mu.Lock()
	p, ok := s.prompts[id]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("question %s is no longer open", id)
	}
	app, host := p.App, p.Host
	s.mu.Unlock()
	if level != "" {
		return s.SetLevel(app, level)
	}
	return s.SetHost(app, host, &allow)
}

func (s *Server) SetMode(m config.Mode) error {
	return s.Update(func(c *config.Config) error { c.Mode = m; return nil })
}

func (s *Server) SetLevel(app string, l config.Level) error {
	if err := checkApp(app); err != nil {
		return err
	}
	return s.Update(func(c *config.Config) error {
		if l == config.Unset {
			delete(c.Levels, app)
		} else {
			c.Levels[app] = l
		}
		return nil
	})
}

// SetHost allows or blocks one destination for an app; nil forgets it.
func (s *Server) SetHost(app, host string, allow *bool) error {
	if err := checkApp(app); err != nil {
		return err
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.ContainsAny(host, " /\n") {
		return fmt.Errorf("%q is not a host name or address", host)
	}
	return s.Update(func(c *config.Config) error {
		if allow == nil {
			delete(c.Hosts[app], host)
			if len(c.Hosts[app]) == 0 {
				delete(c.Hosts, app)
			}
			return nil
		}
		if c.Hosts[app] == nil {
			c.Hosts[app] = map[string]bool{}
		}
		c.Hosts[app][host] = *allow
		return nil
	})
}

func checkApp(app string) error {
	if !filepath.IsAbs(app) || filepath.Clean(app) != app {
		return fmt.Errorf("%q is not a full program path", app)
	}
	return nil
}

// --- state for the interfaces ---

func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Mode, st.Rules, st.Prompts = s.cfg.Mode, len(s.set), len(s.prompts)
	// The daemon's own "dropped" total also counts traffic it let through
	// before any rule existed, so the log is the only correct source.
	for _, a := range s.store.Apps() {
		st.Connections += a.Count
		st.Blocked += a.Blocked
	}
	return st
}

func (s *Server) Config() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Clone()
}

func (s *Server) Prompts() []Prompt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Prompt, 0, len(s.prompts))
	for _, p := range s.prompts {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

func (s *Server) changed() {
	if s.hooks.Changed != nil {
		s.hooks.Changed()
	}
}

var interpreter = regexp.MustCompile(`^(python|node|java|ruby|perl|php|bun|deno|electron|bash|sh)[0-9.]*$`)

// DisplayName is the program's file name, plus the script for interpreters.
func DisplayName(c *pb.Connection) string {
	base := filepath.Base(c.ProcessPath)
	if c.ProcessPath == "" {
		return "unknown"
	}
	if interpreter.MatchString(base) && len(c.ProcessArgs) > 1 {
		if a := c.ProcessArgs[1]; !strings.HasPrefix(a, "-") && strings.Contains(a, "/") {
			return base + " (" + filepath.Base(a) + ")"
		}
	}
	return base
}
