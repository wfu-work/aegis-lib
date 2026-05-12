package probe

import (
	"runtime"
	"testing"
	"time"

	"aegis-lib/protocol"
)

func TestParsePingOutputLinux(t *testing.T) {
	result := &protocol.ProbeResult{}
	parsePingOutput(`PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.

--- 127.0.0.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2042ms
rtt min/avg/max/mdev = 0.026/0.031/0.037/0.004 ms`, result)

	if result.PacketsSent != 3 || result.PacketsReceived != 3 {
		t.Fatalf("packets = %d/%d, want 3/3", result.PacketsSent, result.PacketsReceived)
	}
	if result.PacketLossPercent != 0 {
		t.Fatalf("packet loss = %v, want 0", result.PacketLossPercent)
	}
	if result.LatencyMS != 0 || result.Latency <= 0 {
		t.Fatalf("latency = %s/%dms, want positive sub-millisecond duration", result.Latency, result.LatencyMS)
	}
}

func TestParsePingOutputDarwin(t *testing.T) {
	result := &protocol.ProbeResult{}
	parsePingOutput(`PING 127.0.0.1 (127.0.0.1): 56 data bytes

--- 127.0.0.1 ping statistics ---
3 packets transmitted, 2 packets received, 33.3% packet loss
round-trip min/avg/max/stddev = 0.044/0.058/0.072/0.014 ms`, result)

	if result.PacketsSent != 3 || result.PacketsReceived != 2 {
		t.Fatalf("packets = %d/%d, want 3/2", result.PacketsSent, result.PacketsReceived)
	}
	if result.PacketLossPercent != 33.3 {
		t.Fatalf("packet loss = %v, want 33.3", result.PacketLossPercent)
	}
	if result.LatencyMS != 0 || result.Latency <= 0 {
		t.Fatalf("latency = %s/%dms, want positive sub-millisecond duration", result.Latency, result.LatencyMS)
	}
}

func TestPingArgsUsePlatformTimeoutUnit(t *testing.T) {
	args := pingArgs(2, 1500*time.Millisecond, "example.com")
	if runtime.GOOS == "darwin" {
		assertArgs(t, args, []string{"-c", "2", "-W", "1500", "example.com"})
		return
	}
	assertArgs(t, args, []string{"-c", "2", "-W", "2", "example.com"})
}

func assertArgs(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("args = %#v, want %#v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("args = %#v, want %#v", got, want)
		}
	}
}
