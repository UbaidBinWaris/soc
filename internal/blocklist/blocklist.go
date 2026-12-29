// Package blocklist downloads domain lists and stores them in the hosts format
// the OpenSnitch daemon reads.
package blocklist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const maxListBytes = 64 << 20

// Sources maps a category to the lists it is built from.
var Sources = map[string][]string{
	"malware": {
		"https://v.firebog.net/hosts/Prigent-Malware.txt",
		"https://v.firebog.net/hosts/Prigent-Crypto.txt",
		"https://v.firebog.net/hosts/RPiList-Phishing.txt",
	},
	"trackers": {
		"https://v.firebog.net/hosts/Easyprivacy.txt",
		"https://v.firebog.net/hosts/AdguardDNS.txt",
	},
}

// coreTrackers are matched with all their subdomains from the first connection.
// The daemon compares list entries exactly, so without this a list holding
// "google-analytics.com" would let "www.google-analytics.com" through.
var coreTrackers = []string{
	"2mdn.net", "adform.net", "adjust.com", "adnxs.com", "adsrvr.org", "amazon-adsystem.com",
	"amplitude.com", "app-measurement.com", "appsflyer.com", "bluekai.com", "branch.io", "braze.com",
	"casalemedia.com", "chartbeat.com", "chartbeat.net", "clarity.ms", "crazyegg.com", "criteo.com",
	"criteo.net", "demdex.net", "doubleclick.net", "events.data.microsoft.com", "everesttech.net",
	"fullstory.com", "google-analytics.com", "googleadservices.com", "googlesyndication.com",
	"googletagmanager.com", "heapanalytics.com", "hotjar.com", "hotjar.io", "inmobi.com", "kochava.com",
	"krxd.net", "mathtag.com", "mixpanel.com", "moatads.com", "mouseflow.com", "omtrdc.net",
	"openx.net", "outbrain.com", "pubmatic.com", "quantserve.com", "rubiconproject.com",
	"scorecardresearch.com", "segment.io", "singular.net", "taboola.com", "vortex.data.microsoft.com",
	"zemanta.com",
}

const maxLearned = 50000

type Store struct {
	dir    string
	client *http.Client
	mu     sync.RWMutex
	sets   map[string]map[uint64]struct{} // directory -> hashed domains

	learnMu sync.Mutex
	learned map[string]map[string]struct{} // category -> subdomains seen in use
}

func New(dir string) *Store {
	return &Store{dir: dir, client: &http.Client{Timeout: 90 * time.Second}, sets: map[string]map[uint64]struct{}{}, learned: map[string]map[string]struct{}{}}
}

// Dir is the directory handed to the daemon for one category.
func (s *Store) Dir(category string) string { return filepath.Join(s.dir, category) }

func (s *Store) file(category string) string { return filepath.Join(s.Dir(category), "domains.txt") }

// Available returns the directory for a category once a list exists in it.
func (s *Store) Available(category string) string {
	if info, err := os.Stat(s.file(category)); err != nil || info.Size() == 0 {
		return ""
	}
	return s.Dir(category)
}

func (s *Store) Updated(category string) time.Time {
	info, err := os.Stat(s.file(category))
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func (s *Store) Count(category string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sets[s.Dir(category)])
}

// Contains reports whether a host or any parent domain is on the list.
func (s *Store) Contains(dir, host string) bool {
	listed, _ := s.find(dir, host)
	return listed
}

func (s *Store) find(dir, host string) (listed, exact bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	set := s.sets[dir]
	for d := host; strings.Contains(d, "."); {
		if _, ok := set[key(d)]; ok {
			return true, d == host
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return false, false
}

func (s *Store) learnedFile(category string) string {
	return filepath.Join(s.dir, category+"-learned", "domains.txt")
}

// CoreDir holds the tracker pattern file, in the daemon's regexp list format.
func (s *Store) CoreDir() string { return filepath.Join(s.dir, "trackers-core") }

// LearnedDir returns the directory of learned subdomains, or "" if none exist.
func (s *Store) LearnedDir(category string) string {
	if info, err := os.Stat(s.learnedFile(category)); err != nil || info.Size() == 0 {
		return ""
	}
	return filepath.Dir(s.learnedFile(category))
}

// Learn records a subdomain of a listed domain so the daemon blocks it by name
// from now on. first is true when this created the learned list.
func (s *Store) Learn(category, host string) (first bool, err error) {
	if listed, exact := s.find(s.Dir(category), host); !listed || exact || !domain.MatchString(host) {
		return false, nil
	}
	s.learnMu.Lock()
	defer s.learnMu.Unlock()
	set := s.learned[category]
	if set == nil {
		set = map[string]struct{}{}
		s.learned[category] = set
	}
	if _, known := set[host]; known || len(set) >= maxLearned {
		return false, nil
	}
	set[host] = struct{}{}
	if err := writeHosts(s.learnedFile(category), set); err != nil {
		delete(set, host)
		return false, err
	}
	return len(set) == 1, nil
}

// WriteCore stores the tracker pattern file.
func (s *Store) WriteCore() error {
	quoted := make([]string, len(coreTrackers))
	for i, d := range coreTrackers {
		quoted[i] = regexp.QuoteMeta(d)
	}
	return atomicWrite(filepath.Join(s.CoreDir(), "pattern.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, `(^|\.)(%s)$`+"\n", strings.Join(quoted, "|"))
	})
}

func key(host string) uint64 {
	h := fnv.New64a()
	io.WriteString(h, host)
	return h.Sum64()
}

// LoadAll reads the lists already on disk into memory.
func (s *Store) LoadAll() error {
	var errs []error
	for category := range Sources {
		f, err := os.Open(s.file(category))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		set := map[uint64]struct{}{}
		err = parse(f, func(d string) { set[key(d)] = struct{}{} })
		f.Close()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.mu.Lock()
		s.sets[s.Dir(category)] = set
		s.mu.Unlock()

		if lf, err := os.Open(s.learnedFile(category)); err == nil {
			learned := map[string]struct{}{}
			err = parse(lf, func(d string) { learned[d] = struct{}{} })
			lf.Close()
			errs = append(errs, err)
			s.learnMu.Lock()
			s.learned[category] = learned
			s.learnMu.Unlock()
		}
	}
	return errors.Join(errs...)
}

// Update refreshes one category. The old list stays in place unless every
// source downloads and contains entries, so an outage never removes protection.
func (s *Store) Update(ctx context.Context, category string) (int, error) {
	urls, ok := Sources[category]
	if !ok {
		return 0, fmt.Errorf("unknown list %q", category)
	}
	domains := map[string]struct{}{}
	for _, u := range urls {
		before := len(domains)
		if err := s.fetch(ctx, u, domains); err != nil {
			return 0, fmt.Errorf("%s: %w", u, err)
		}
		if len(domains) == before {
			return 0, fmt.Errorf("%s: no domains found", u)
		}
	}
	if err := writeHosts(s.file(category), domains); err != nil {
		return 0, err
	}
	set := make(map[uint64]struct{}, len(domains))
	for d := range domains {
		set[key(d)] = struct{}{}
	}
	s.mu.Lock()
	s.sets[s.Dir(category)] = set
	s.mu.Unlock()
	return len(domains), nil
}

func (s *Store) fetch(ctx context.Context, url string, into map[string]struct{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "blocklist-updater")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server answered %s", resp.Status)
	}
	return parse(io.LimitReader(resp.Body, maxListBytes), func(d string) { into[d] = struct{}{} })
}

func writeHosts(path string, domains map[string]struct{}) error {
	return atomicWrite(path, func(w *bufio.Writer) {
		for d := range domains {
			fmt.Fprintf(w, "0.0.0.0 %s\n", d)
		}
	})
}

func atomicWrite(path string, fill func(*bufio.Writer)) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// The daemon ignores dot files, so it never loads a half-written list.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriter(tmp)
	fill(w)
	if err := errors.Join(w.Flush(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var domain = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`)

// parse accepts hosts files ("0.0.0.0 name") and plain lists of names.
func parse(r io.Reader, add func(string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		if net.ParseIP(name) != nil {
			if len(fields) < 2 {
				continue
			}
			name = fields[1]
		}
		if len(name) <= 253 && domain.MatchString(name) {
			add(name)
		}
	}
	return sc.Err()
}
