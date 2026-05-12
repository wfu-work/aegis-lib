package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"aegis-lib/protocol"
)

type Runner struct {
	Client *http.Client
}

func NewRunner() *Runner {
	return &Runner{}
}

func (r *Runner) Run(ctx context.Context, task protocol.ProbeTask) (*protocol.ProbeResult, error) {
	switch strings.ToLower(task.Type) {
	case protocol.ProbeTypeHTTP, "https":
		return r.RunHTTP(ctx, task)
	case protocol.ProbeTypeTCP:
		return r.RunTCP(ctx, task)
	case protocol.ProbeTypeICMP, "ping":
		return r.RunPing(ctx, task)
	default:
		result := newResult(task)
		result.Error = "unsupported probe type: " + task.Type
		return result, errors.New(result.Error)
	}
}

func (r *Runner) RunHTTP(ctx context.Context, task protocol.ProbeTask) (*protocol.ProbeResult, error) {
	result := newResult(task)
	timeout := normalizedTimeout(task.Timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := task.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, task.Target, strings.NewReader(task.Body))
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	for k, v := range task.Headers {
		req.Header.Set(k, v)
	}

	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	start := time.Now()
	resp, err := client.Do(req)
	result.Latency = time.Since(start)
	result.LatencyMS = result.Latency.Milliseconds()
	result.Timestamp = time.Now()
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	expectedStatus := task.ExpectedStatus
	if expectedStatus == 0 {
		expectedStatus = http.StatusOK
	}
	result.KeywordMatched = task.Keyword == "" || strings.Contains(string(body), task.Keyword)
	result.Success = resp.StatusCode == expectedStatus && result.KeywordMatched
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		notAfter := resp.TLS.PeerCertificates[0].NotAfter
		days := int(time.Until(notAfter).Hours() / 24)
		result.CertNotAfter = &notAfter
		result.CertExpireDays = &days
	} else if strings.HasPrefix(strings.ToLower(task.Target), "https://") {
		fillCertificateInfo(ctx, task.Target, result)
	}
	if !result.Success {
		result.Error = "http probe failed"
	}
	return result, nil
}

func (r *Runner) RunTCP(ctx context.Context, task protocol.ProbeTask) (*protocol.ProbeResult, error) {
	result := newResult(task)
	timeout := normalizedTimeout(task.Timeout)
	dialer := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", task.Target)
	result.Latency = time.Since(start)
	result.LatencyMS = result.Latency.Milliseconds()
	result.Timestamp = time.Now()
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	conn.Close()
	result.Success = true
	return result, nil
}

func (r *Runner) RunPing(ctx context.Context, task protocol.ProbeTask) (*protocol.ProbeResult, error) {
	result := newResult(task)
	count := task.Count
	if count <= 0 {
		count = 3
	}
	timeout := normalizedTimeout(task.Timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Duration(count)*time.Second)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "ping", pingArgs(count, timeout, task.Target)...)
	output, err := cmd.CombinedOutput()
	result.Latency = time.Since(start)
	result.LatencyMS = result.Latency.Milliseconds()
	result.Timestamp = time.Now()
	result.PacketsSent = count
	parsePingOutput(string(output), result)
	result.Success = err == nil && result.PacketLossPercent < 100
	if err != nil {
		result.Error = strings.TrimSpace(string(output))
		if result.Error == "" {
			result.Error = err.Error()
		}
		return result, err
	}
	return result, nil
}

func newResult(task protocol.ProbeTask) *protocol.ProbeResult {
	return &protocol.ProbeResult{
		Type:      protocol.MessageTypeProbeResult,
		TaskID:    task.ID,
		ProbeType: task.Type,
		Target:    task.Target,
		Timestamp: time.Now(),
	}
}

func normalizedTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 5 * time.Second
	}
	return timeout
}

func pingArgs(count int, timeout time.Duration, target string) []string {
	switch runtime.GOOS {
	case "darwin":
		waitMS := int(timeout / time.Millisecond)
		if waitMS <= 0 {
			waitMS = 1
		}
		return []string{"-c", strconv.Itoa(count), "-W", strconv.Itoa(waitMS), target}
	default:
		waitSeconds := int(timeout / time.Second)
		if timeout%time.Second != 0 {
			waitSeconds++
		}
		if waitSeconds <= 0 {
			waitSeconds = 1
		}
		return []string{"-c", strconv.Itoa(count), "-W", strconv.Itoa(waitSeconds), target}
	}
}

func fillCertificateInfo(ctx context.Context, target string, result *protocol.ProbeResult) {
	host := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	host = strings.Split(host, "/")[0]
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(&dialer, "tcp", host, &tls.Config{ServerName: strings.Split(host, ":")[0]})
	if err != nil {
		return
	}
	defer conn.Close()
	_ = ctx
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return
	}
	notAfter := certs[0].NotAfter
	days := int(time.Until(notAfter).Hours() / 24)
	result.CertNotAfter = &notAfter
	result.CertExpireDays = &days
}

func parsePingOutput(output string, result *protocol.ProbeResult) {
	rePackets := regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received.*?([0-9.]+)% packet loss`)
	if m := rePackets.FindStringSubmatch(output); len(m) == 4 {
		result.PacketsSent, _ = strconv.Atoi(m[1])
		result.PacketsReceived, _ = strconv.Atoi(m[2])
		result.PacketLossPercent, _ = strconv.ParseFloat(m[3], 64)
	}
	reLatency := regexp.MustCompile(`= [0-9.]+/([0-9.]+)/[0-9.]+/[0-9.]+ ms`)
	if m := reLatency.FindStringSubmatch(output); len(m) == 2 {
		avg, _ := strconv.ParseFloat(m[1], 64)
		result.Latency = time.Duration(avg * float64(time.Millisecond))
		result.LatencyMS = result.Latency.Milliseconds()
	}
}
