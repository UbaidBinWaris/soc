package rules

import (
	"sort"
	"strings"
	"testing"

	"github.com/UbaidBinWaris/soc/internal/config"
	pb "github.com/UbaidBinWaris/soc/internal/osproto"
)

var lists = Lists{Malware: "/l/malware", Trackers: "/l/trackers"}

func inList(dir, host string) bool {
	return dir == "/l/malware" && host == "evil.test" || dir == "/l/trackers" && host == "ads.test"
}

func policy(mode config.Mode, edit func(*config.Config)) []*pb.Rule {
	c := config.Default()
	c.Mode, c.BlockTrackers = mode, true
	if edit != nil {
		edit(&c)
	}
	return Build(c, lists)
}

func verdict(set []*pb.Rule, app, host string) string {
	r := Evaluate(set, &pb.Connection{ProcessPath: app, DstHost: host, DstIp: "203.0.113.9"}, inList)
	if r == nil {
		return "undecided"
	}
	return r.Action
}

func TestLevelsDecideWhatAnAppMayReach(t *testing.T) {
	set := policy(config.Ask, func(c *config.Config) {
		c.Levels = map[string]config.Level{
			"/bin/full": config.Full, "/bin/std": config.Standard,
			"/bin/lim": config.Limited, "/bin/no": config.Blocked,
		}
		c.Hosts = map[string]map[string]bool{
			"/bin/lim": {"ok.test": true},
			"/bin/std": {"bad.test": false},
			"/bin/no":  {"ok.test": true},
		}
	})
	for _, tc := range []struct{ app, host, want string }{
		{"/bin/full", "ok.test", Allow}, {"/bin/full", "ads.test", Allow}, {"/bin/full", "evil.test", Deny},
		{"/bin/std", "ok.test", Allow}, {"/bin/std", "ads.test", Deny}, {"/bin/std", "bad.test", Deny},
		{"/bin/lim", "ok.test", Allow}, {"/bin/lim", "other.test", Deny},
		{"/bin/no", "ok.test", Deny},
		{"/bin/new", "ok.test", "undecided"}, {"/bin/new", "ads.test", Deny},
	} {
		if got := verdict(set, tc.app, tc.host); got != tc.want {
			t.Errorf("%s -> %s: got %s, want %s", tc.app, tc.host, got, tc.want)
		}
	}
}

func TestModesHandleUnknownApps(t *testing.T) {
	for mode, want := range map[config.Mode]string{
		config.Observe: Allow, config.Ask: "undecided", config.Lockdown: Deny,
	} {
		if got := verdict(policy(mode, nil), "/bin/new", "ok.test"); got != want {
			t.Errorf("%s: got %s, want %s", mode, got, want)
		}
	}
}

func TestLockdownKeepsNameLookupsAndLoopbackWorking(t *testing.T) {
	set := policy(config.Lockdown, nil)
	if got := verdict(set, "/usr/lib/systemd/systemd-resolved", ""); got != Allow {
		t.Errorf("resolver: got %s", got)
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		if r := Evaluate(set, &pb.Connection{ProcessPath: "/bin/x", DstIp: ip}, inList); r.Action != Allow {
			t.Errorf("%s: got %s", ip, r.Action)
		}
	}
}

func TestLockdownDoesNotSurviveARestart(t *testing.T) {
	for _, r := range policy(config.Lockdown, nil) {
		if r.Operator.Operand == "true" && r.Duration == always {
			t.Errorf("%s would lock the machine out permanently", r.Name)
		}
	}
}

func TestNamesAreSafeUniqueAndOrdered(t *testing.T) {
	set := policy(config.Observe, func(c *config.Config) {
		c.Levels = map[string]config.Level{
			"/a/node": config.Full, "/b/node": config.Full,
			"/x/../../etc/cron.d/evil": config.Blocked, "/opt/My App/run me": config.Limited,
		}
	})
	seen := map[string]bool{}
	names := make([]string, 0, len(set))
	for _, r := range set {
		if seen[r.Name] {
			t.Errorf("duplicate rule name %s", r.Name)
		}
		if strings.ContainsAny(r.Name, "/ ") || strings.Contains(r.Name, "..") || !Owned(r.Name) {
			t.Errorf("unsafe rule name %q", r.Name)
		}
		if !r.Precedence {
			t.Errorf("%s must stop evaluation or a later deny could override it", r.Name)
		}
		seen[r.Name] = true
		names = append(names, r.Name)
	}
	if !sort.StringsAreSorted(names) {
		t.Error("rules are not in evaluation order")
	}
	if Owned("my-own-rule") || Owned("000-allow-ssh") {
		t.Error("rules made by the user must not be treated as ours")
	}
}

func TestListRulesAreNeverSavedToDisk(t *testing.T) {
	set := policy(config.Observe, func(c *config.Config) { c.BlockTrackers, c.BlockMalware = true, true })
	lists := 0
	for _, r := range set {
		if !IsList(r) {
			continue
		}
		lists++
		if r.Duration == always {
			t.Errorf("%s would be saved: the daemon stalls every new connection when it reloads it", r.Name)
		}
	}
	if lists < 2 {
		t.Fatalf("only %d list rules were built, so this test checks nothing", lists)
	}
}
