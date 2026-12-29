package capture

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPruneKeepsNewestAndForeignFiles(t *testing.T) {
	dir := t.TempDir()
	for i, n := range []string{"soc_1.pcapng", "soc_2.pcapng", "soc_3.pcapng", "evidence.pcapng"} {
		p := filepath.Join(dir, n)
		os.WriteFile(p, make([]byte, 100), 0o600)
		os.Chtimes(p, time.Time{}, time.Now().Add(time.Duration(i-10)*time.Minute))
	}
	if err := prune(dir, 200); err != nil {
		t.Fatal(err)
	}
	if got := Files(dir); len(got) != 2 || filepath.Base(got[0]) != "soc_2.pcapng" {
		t.Errorf("got %v", got)
	}
	prune(dir, 0)
	if got := Files(dir); len(got) != 1 {
		t.Errorf("the file being written must survive: %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence.pcapng")); err != nil {
		t.Error("deleted a file that is not ours")
	}
}

func TestDefaultRoutePrefersLowestMetric(t *testing.T) {
	head := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
	got, err := defaultRoute(strings.NewReader(head +
		"wlan0\t00000000\t0164A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t0164A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"))
	if err != nil || got != "eth0" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := defaultRoute(strings.NewReader(head)); err == nil {
		t.Error("being offline should be reported")
	}
}

func TestFailureIsReportedNotHidden(t *testing.T) {
	c := New(t.TempDir())
	c.iface = func() (string, error) { return "nope0", nil }
	c.bin = "false"
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	go c.Run(ctx, 64)
	time.Sleep(300 * time.Millisecond)
	if s := c.State(); s.Running || s.Error == "" {
		t.Errorf("state %+v", s)
	}
}
