package linux

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"aegis-lib/protocol"
)

type Checker struct {
	AgentID string
}

func NewChecker(agentID string) *Checker {
	return &Checker{AgentID: agentID}
}

func (c *Checker) Check(ctx context.Context, task protocol.SecurityCheckTask) (*protocol.SecurityCheckResult, error) {
	result := &protocol.SecurityCheckResult{
		Type:      protocol.MessageTypeSecurityResult,
		AgentID:   c.AgentID,
		TaskID:    task.ID,
		Timestamp: time.Now(),
	}
	if err := ctx.Err(); err != nil {
		result.Error = err.Error()
		return result, err
	}
	all := []protocol.SecurityFinding{
		checkRootSSHLogin(),
		checkPasswordSSHLogin(),
		checkEmptyPasswordUsers(),
		checkWorldWritableSensitiveFiles(),
		checkSuspiciousCron(),
		checkDangerousListeningPorts(ctx),
	}
	result.Findings = filterFindings(all, task.RuleIDs)
	return result, nil
}

func checkRootSSHLogin() protocol.SecurityFinding {
	f := protocol.SecurityFinding{
		RuleID: "linux.ssh.root_login", RuleName: "SSH root login", Risk: protocol.RiskHigh,
		Suggestion: "Set PermitRootLogin no in sshd_config unless root SSH access is explicitly required.",
	}
	value, err := readSSHDOption("PermitRootLogin")
	if err != nil {
		f.CollectError = err.Error()
		return f
	}
	f.Matched = strings.EqualFold(value, "yes")
	f.Detail = "PermitRootLogin=" + value
	return f
}

func checkPasswordSSHLogin() protocol.SecurityFinding {
	f := protocol.SecurityFinding{
		RuleID: "linux.ssh.password_auth", RuleName: "SSH password authentication", Risk: protocol.RiskMedium,
		Suggestion: "Prefer key-based login and set PasswordAuthentication no.",
	}
	value, err := readSSHDOption("PasswordAuthentication")
	if err != nil {
		f.CollectError = err.Error()
		return f
	}
	f.Matched = strings.EqualFold(value, "yes")
	f.Detail = "PasswordAuthentication=" + value
	return f
}

func checkEmptyPasswordUsers() protocol.SecurityFinding {
	f := protocol.SecurityFinding{
		RuleID: "linux.user.empty_password", RuleName: "Empty password users", Risk: protocol.RiskCritical,
		Suggestion: "Lock users with empty password hashes and review account provisioning.",
	}
	file, err := os.Open("/etc/shadow")
	if err != nil {
		f.CollectError = err.Error()
		return f
	}
	defer file.Close()
	var users []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) > 1 && parts[1] == "" {
			users = append(users, parts[0])
		}
	}
	f.Matched = len(users) > 0
	f.Detail = strings.Join(users, ",")
	return f
}

func checkWorldWritableSensitiveFiles() protocol.SecurityFinding {
	f := protocol.SecurityFinding{
		RuleID: "linux.file.world_writable_sensitive", RuleName: "World writable sensitive files", Risk: protocol.RiskHigh,
		Suggestion: "Remove world-writable permission from sensitive system files.",
	}
	paths := []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers"}
	var hits []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err == nil && info.Mode().Perm()&0002 != 0 {
			hits = append(hits, path)
		}
	}
	f.Matched = len(hits) > 0
	f.Detail = strings.Join(hits, ",")
	return f
}

func checkSuspiciousCron() protocol.SecurityFinding {
	f := protocol.SecurityFinding{
		RuleID: "linux.cron.suspicious", RuleName: "Suspicious cron entries", Risk: protocol.RiskMedium,
		Suggestion: "Review cron entries that download or execute remote scripts.",
	}
	var hits []string
	for _, path := range cronPaths() {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.Contains(line, "curl ") || strings.Contains(line, "wget ") || strings.Contains(line, "bash -c") {
				hits = append(hits, path+": "+line)
			}
		}
		file.Close()
	}
	f.Matched = len(hits) > 0
	f.Detail = strings.Join(hits, "\n")
	return f
}

func checkDangerousListeningPorts(ctx context.Context) protocol.SecurityFinding {
	f := protocol.SecurityFinding{
		RuleID: "linux.port.dangerous_listen", RuleName: "Dangerous listening ports", Risk: protocol.RiskMedium,
		Suggestion: "Review public exposure of database and remote administration ports.",
	}
	if _, err := exec.LookPath("ss"); err != nil {
		f.CollectError = err.Error()
		return f
	}
	output, err := exec.CommandContext(ctx, "ss", "-lnt").Output()
	if err != nil {
		f.CollectError = err.Error()
		return f
	}
	dangerous := []string{":3306", ":5432", ":6379", ":27017", ":9200", ":11211"}
	var hits []string
	for _, line := range strings.Split(string(output), "\n") {
		for _, port := range dangerous {
			if strings.Contains(line, port) {
				hits = append(hits, strings.TrimSpace(line))
			}
		}
	}
	f.Matched = len(hits) > 0
	f.Detail = strings.Join(hits, "\n")
	return f
}

func readSSHDOption(key string) (string, error) {
	file, err := os.Open("/etc/ssh/sshd_config")
	if err != nil {
		return "", err
	}
	defer file.Close()
	value := ""
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], key) {
			value = fields[1]
		}
	}
	if value == "" {
		value = "default"
	}
	return value, scanner.Err()
}

func cronPaths() []string {
	paths := []string{"/etc/crontab"}
	filepath.WalkDir("/etc/cron.d", func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			paths = append(paths, path)
		}
		return nil
	})
	return paths
}

func filterFindings(findings []protocol.SecurityFinding, ids []string) []protocol.SecurityFinding {
	if len(ids) == 0 {
		return findings
	}
	allowed := make(map[string]bool, len(ids))
	for _, id := range ids {
		allowed[id] = true
	}
	var out []protocol.SecurityFinding
	for _, finding := range findings {
		if allowed[finding.RuleID] {
			out = append(out, finding)
		}
	}
	return out
}
