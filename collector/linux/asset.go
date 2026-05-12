package linux

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aegis-lib/internal/linuxfs"
	"aegis-lib/protocol"
)

type AssetCollector struct {
	AgentID string
}

func NewAssetCollector(agentID string) *AssetCollector {
	return &AssetCollector{AgentID: agentID}
}

func (c *AssetCollector) CollectAssets(ctx context.Context) (*protocol.AssetSnapshot, error) {
	snapshot := &protocol.AssetSnapshot{
		Type:      protocol.MessageTypeAssetSnapshot,
		AgentID:   c.AgentID,
		Timestamp: time.Now(),
	}
	if err := ctx.Err(); err != nil {
		snapshot.Error = err.Error()
		return snapshot, err
	}
	snapshot.Ports = collectPorts()
	snapshot.Processes = collectProcessList()
	snapshot.Users = collectUsers()
	snapshot.Services = collectServices(ctx)
	snapshot.CronEntries = collectCronEntries()
	snapshot.Interfaces = readInterfaces()
	if disks, err := collectDisks(); err == nil {
		snapshot.Disks = disks
	} else {
		snapshot.Error = appendError(snapshot.Error, err)
	}
	return snapshot, nil
}

func collectPorts() []protocol.PortInfo {
	var ports []protocol.PortInfo
	ports = append(ports, readPorts("/proc/net/tcp", "tcp")...)
	ports = append(ports, readPorts("/proc/net/tcp6", "tcp6")...)
	ports = append(ports, readPorts("/proc/net/udp", "udp")...)
	ports = append(ports, readPorts("/proc/net/udp6", "udp6")...)
	return ports
}

func readPorts(path, proto string) []protocol.PortInfo {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	var ports []protocol.PortInfo
	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo == 1 {
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		state := fields[3]
		if strings.HasPrefix(proto, "tcp") && state != "0A" {
			continue
		}
		ports = append(ports, protocol.PortInfo{
			Protocol:  proto,
			LocalAddr: decodeAddress(fields[1]),
			State:     state,
		})
	}
	return ports
}

func decodeAddress(value string) string {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return value
	}
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return value
	}
	return "*:" + strconv.Itoa(int(port))
}

func collectProcessList() []protocol.ProcessInfo {
	pids, err := linuxfs.ListNumericProcDirs()
	if err != nil {
		return nil
	}
	out := make([]protocol.ProcessInfo, 0, len(pids))
	for _, pid := range pids {
		item := protocol.ProcessInfo{PID: pid}
		if b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err == nil {
			item.Command = strings.TrimSpace(string(b))
		}
		if b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
			fields := strings.Fields(string(b))
			if len(fields) > 3 {
				item.State = fields[2]
				item.PPID, _ = strconv.Atoi(fields[3])
			}
		}
		if item.Command != "" {
			out = append(out, item)
		}
	}
	return out
}

func collectUsers() []protocol.UserInfo {
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return nil
	}
	defer file.Close()

	var users []protocol.UserInfo
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		users = append(users, protocol.UserInfo{
			Name: parts[0], UID: parts[2], GID: parts[3], Home: parts[5], Shell: parts[6],
		})
	}
	return users
}

func collectServices(ctx context.Context) []protocol.ServiceInfo {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, "systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}
	var services []protocol.ServiceInfo
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		services = append(services, protocol.ServiceInfo{Name: fields[0], Enabled: fields[1]})
	}
	return services
}

func collectCronEntries() []protocol.CronEntry {
	var entries []protocol.CronEntry
	paths := []string{"/etc/crontab"}
	filepath.WalkDir("/etc/cron.d", func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			paths = append(paths, path)
		}
		return nil
	})
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			entries = append(entries, protocol.CronEntry{Source: path, Command: line})
		}
		file.Close()
	}
	return entries
}
