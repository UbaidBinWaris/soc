// Package rules turns the user's policy into OpenSnitch rules.
//
// The daemon walks rules in name order and stops at the first deny, or at the
// first allow marked "precedence". Every rule here is one of those two, so the
// numeric prefix alone decides which rule wins.
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/UbaidBinWaris/soc/internal/config"
	pb "github.com/UbaidBinWaris/soc/internal/osproto"
)

const (
	Allow = "allow"
	Deny  = "deny"

	always  = "always"
	session = "until restart"
)

// Lists are the directories holding the domain blocklists. Empty ones are
// skipped, because the daemon rejects a list that does not exist.
type Lists struct {
	Malware         string
	MalwareLearned  string
	Trackers        string
	TrackersLearned string
	TrackersCore    string // regular expressions rather than names
}

var ownName = regexp.MustCompile(`^\d{3}-soc-`)

// Owned reports whether a rule belongs to this program. Others are left alone.
func Owned(name string) bool { return ownName.MatchString(name) }

// IsList reports whether a rule matches against a blocklist.
func IsList(r *pb.Rule) bool { return r.GetOperator().GetType() == "lists" }

// SystemApps always keep working, so ask and lockdown modes cannot break name
// lookups, the clock or Wi-Fi.
var SystemApps = []string{
	"/usr/lib/systemd/systemd-resolved",
	"/usr/lib/systemd/systemd-timesyncd",
	"/usr/lib/systemd/systemd-networkd",
	"/usr/bin/NetworkManager",
}

// Build returns the complete rule set for a policy, sorted by name.
func Build(c config.Config, lists Lists) []*pb.Rule {
	out := []*pb.Rule{
		quiet(rule("000-soc-loopback4", Allow, always, op("network", "dest.network", "127.0.0.0/8"))),
		quiet(rule("001-soc-loopback6", Allow, always, op("network", "dest.network", "::1/128"))),
	}
	// List rules are never saved to disk: when the daemon reloads a saved one, it
	// holds up every new connection on the machine for several seconds.
	block := func(on bool, name, operand, dir string) {
		if on && dir != "" {
			out = append(out, rule(name, Deny, session, op("lists", operand, dir)))
		}
	}
	block(c.BlockMalware, "020-soc-list-malware", "lists.domains", lists.Malware)
	block(c.BlockMalware, "021-soc-list-malware-learned", "lists.domains", lists.MalwareLearned)
	block(c.BlockTrackers, "200-soc-list-trackers", "lists.domains", lists.Trackers)
	block(c.BlockTrackers, "201-soc-list-trackers-learned", "lists.domains", lists.TrackersLearned)
	block(c.BlockTrackers, "202-soc-list-trackers-core", "lists.domains_regexp", lists.TrackersCore)
	for _, p := range SystemApps {
		out = append(out, rule("030-soc-system-"+slug(p), Allow, always, app(p)))
	}
	for path, level := range c.Levels {
		id := slug(path)
		switch level {
		case config.Blocked:
			out = append(out, rule("100-soc-blocked-"+id, Deny, always, app(path)))
		case config.Full:
			out = append(out, rule("120-soc-full-"+id, Allow, always, app(path)))
		case config.Standard:
			out = append(out, rule("400-soc-standard-"+id, Allow, always, app(path)))
		case config.Limited:
			out = append(out, rule("500-soc-limited-"+id, Deny, always, app(path)))
		}
	}
	for path, hosts := range c.Hosts {
		for host, allowed := range hosts {
			id := slug(path) + "-" + hash(host)
			if allowed {
				out = append(out, rule("300-soc-host-"+id, Allow, always, appHost(path, host)))
			} else {
				out = append(out, rule("110-soc-host-"+id, Deny, always, appHost(path, host)))
			}
		}
	}
	// These two last only until the daemon restarts, so a reboot always
	// recovers from a lockdown that cut off something important.
	switch c.Mode {
	case config.Observe:
		out = append(out, rule("900-soc-observe", Allow, session, op("simple", "true", "")))
	case config.Lockdown:
		out = append(out, rule("990-soc-lockdown", Deny, session, op("simple", "true", "")))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func rule(name, action, duration string, o *pb.Operator) *pb.Rule {
	return &pb.Rule{
		Name: name, Enabled: true, Precedence: true,
		Action: action, Duration: duration, Operator: o,
	}
}

func quiet(r *pb.Rule) *pb.Rule { r.Nolog = true; return r }

func op(kind, operand, data string) *pb.Operator {
	return &pb.Operator{Type: kind, Operand: operand, Data: data}
}

func app(path string) *pb.Operator {
	return &pb.Operator{Type: "simple", Operand: "process.path", Data: path, Sensitive: true}
}

func appHost(path, host string) *pb.Operator {
	target := op("simple", "dest.host", host)
	if net.ParseIP(host) != nil {
		target = op("simple", "dest.ip", host)
	}
	return &pb.Operator{Type: "list", Operand: "list", List: []*pb.Operator{app(path), target}}
}

var unsafe = regexp.MustCompile(`[^a-zA-Z0-9._]+`)

// slug names a rule after the program; the hash keeps two programs with the
// same file name apart. Rule names become file names, so "/" must never pass.
func slug(path string) string {
	base := strings.Trim(unsafe.ReplaceAllString(filepath.Base(path), "_"), "._")
	if len(base) > 40 {
		base = base[:40]
	}
	return base + "-" + hash(path)
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// Target is the name a decision about this connection is stored under.
func Target(c *pb.Connection) string {
	if c.DstHost != "" {
		return c.DstHost
	}
	return c.DstIp
}

// Evaluate applies a rule set to a connection the way the daemon does. inList
// answers whether a host is in the blocklist stored in a directory.
func Evaluate(set []*pb.Rule, c *pb.Connection, inList func(dir, host string) bool) *pb.Rule {
	for _, r := range set {
		if r.Enabled && match(r.Operator, c, inList) {
			return r
		}
	}
	return nil
}

func match(o *pb.Operator, c *pb.Connection, inList func(dir, host string) bool) bool {
	switch o.Operand {
	case "true":
		return true
	case "list":
		for _, sub := range o.List {
			if !match(sub, c, inList) {
				return false
			}
		}
		return len(o.List) > 0
	case "process.path":
		return c.ProcessPath == o.Data
	case "dest.host":
		return strings.EqualFold(c.DstHost, o.Data)
	case "dest.ip":
		return c.DstIp == o.Data
	case "dest.network":
		_, n, err := net.ParseCIDR(o.Data)
		ip := net.ParseIP(c.DstIp)
		return err == nil && ip != nil && n.Contains(ip)
	case "lists.domains", "lists.domains_regexp":
		return inList != nil && c.DstHost != "" && inList(o.Data, strings.ToLower(c.DstHost))
	}
	return false
}
