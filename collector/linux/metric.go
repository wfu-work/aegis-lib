package linux

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aegis-lib/internal/linuxfs"
	"aegis-lib/protocol"
)

type MetricCollector struct {
	AgentID string
}

func NewMetricCollector(agentID string) *MetricCollector {
	return &MetricCollector{AgentID: agentID}
}

func (c *MetricCollector) Collect(ctx context.Context) (*protocol.MetricSample, error) {
	start := time.Now()
	sample := &protocol.MetricSample{
		Type:      protocol.MessageTypeMetricSample,
		AgentID:   c.AgentID,
		Timestamp: start,
	}
	if err := ctx.Err(); err != nil {
		sample.Error = err.Error()
		return sample, err
	}

	cpu, err := collectCPU(ctx)
	if err != nil {
		sample.Error = appendError(sample.Error, err)
	} else {
		sample.CPU = cpu
	}
	if memory, swap, err := collectMemory(); err != nil {
		sample.Error = appendError(sample.Error, err)
	} else {
		sample.Memory = memory
		sample.Swap = swap
	}
	if disks, err := collectDisks(); err != nil {
		sample.Error = appendError(sample.Error, err)
	} else {
		sample.Disks = disks
	}
	if networks, err := collectNetworks(); err != nil {
		sample.Error = appendError(sample.Error, err)
	} else {
		sample.Networks = networks
	}
	sample.Connections = collectConnections()
	sample.Processes.Total = countProcesses()
	sample.CollectCost = time.Since(start)
	if sample.Error != "" {
		return sample, nil
	}
	return sample, nil
}

func collectCPU(ctx context.Context) (protocol.CPUMetric, error) {
	start := time.Now()
	before, err := linuxfs.ReadCPUStat()
	if err != nil {
		return protocol.CPUMetric{}, err
	}
	timer := time.NewTimer(250 * time.Millisecond)
	select {
	case <-ctx.Done():
		timer.Stop()
		return protocol.CPUMetric{}, ctx.Err()
	case <-timer.C:
	}
	after, err := linuxfs.ReadCPUStat()
	if err != nil {
		return protocol.CPUMetric{}, err
	}
	totalDelta := after.Total() - before.Total()
	idleDelta := after.IdleAll() - before.IdleAll()
	usage := 0.0
	if totalDelta > 0 {
		usage = float64(totalDelta-idleDelta) / float64(totalDelta) * 100
	}
	load1, load5, load15, _ := linuxfs.ReadLoadAvg()
	model, cores := readCPUInfo()
	return protocol.CPUMetric{
		Model:       model,
		Cores:       cores,
		Usage:       usage,
		Load1:       load1,
		Load5:       load5,
		Load15:      load15,
		SampledAt:   time.Now(),
		SampleDelta: time.Since(start),
	}, nil
}

func collectMemory() (protocol.MemoryMetric, protocol.SwapMetric, error) {
	mem, err := linuxfs.ReadMemInfo()
	if err != nil {
		return protocol.MemoryMetric{}, protocol.SwapMetric{}, err
	}
	total := mem["MemTotal"]
	available := mem["MemAvailable"]
	if available == 0 {
		available = mem["MemFree"] + mem["Buffers"] + mem["Cached"]
	}
	used := total - available
	swapTotal := mem["SwapTotal"]
	swapFree := mem["SwapFree"]
	swapUsed := swapTotal - swapFree
	return protocol.MemoryMetric{
			Total: total, Available: available, Used: used, UsedPercent: percent(used, total),
		}, protocol.SwapMetric{
			Total: swapTotal, Free: swapFree, Used: swapUsed, UsedPercent: percent(swapUsed, swapTotal),
		}, nil
}

func collectDisks() ([]protocol.DiskMetric, error) {
	file, err := os.Open("/proc/mounts")
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var disks []protocol.DiskMetric
	seen := map[string]bool{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		device, mountpoint, fsType := fields[0], fields[1], fields[2]
		if seen[mountpoint] || skipFSType(fsType) || skipDiskMount(device, mountpoint, fsType) {
			continue
		}
		seen[mountpoint] = true
		stat, err := linuxfs.StatFS(mountpoint)
		if err != nil {
			continue
		}
		total := stat.Blocks * uint64(stat.Bsize)
		free := stat.Bavail * uint64(stat.Bsize)
		used := total - free
		inodesTotal := stat.Files
		inodesFree := stat.Ffree
		inodesUsed := inodesTotal - inodesFree
		disks = append(disks, protocol.DiskMetric{
			Device: device, Mountpoint: mountpoint, FSType: fsType,
			Total: total, Free: free, Used: used, UsedPercent: percent(used, total),
			InodesTotal: inodesTotal, InodesFree: inodesFree, InodesUsed: inodesUsed,
			InodePercent: percent(inodesUsed, inodesTotal),
		})
	}
	return disks, scanner.Err()
}

func collectNetworks() ([]protocol.NetworkMetric, error) {
	file, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var out []protocol.NetworkMetric
	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		if skipNetworkInterface(name) {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 16 {
			continue
		}
		out = append(out, protocol.NetworkMetric{
			Name: name, RxBytes: parseUint(fields[0]), RxPackets: parseUint(fields[1]),
			RxErrors: parseUint(fields[2]), RxDropped: parseUint(fields[3]),
			TxBytes: parseUint(fields[8]), TxPackets: parseUint(fields[9]),
			TxErrors: parseUint(fields[10]), TxDropped: parseUint(fields[11]),
		})
	}
	return out, scanner.Err()
}

func skipDiskMount(device, mountpoint, fsType string) bool {
	fsType = strings.ToLower(strings.TrimSpace(fsType))
	mountpoint = strings.TrimSpace(mountpoint)
	device = strings.TrimSpace(device)
	if mountpoint == "" || device == "" {
		return true
	}
	if strings.HasPrefix(mountpoint, "/dev") ||
		strings.HasPrefix(mountpoint, "/proc") ||
		strings.HasPrefix(mountpoint, "/run") ||
		strings.HasPrefix(mountpoint, "/sys") ||
		strings.HasPrefix(mountpoint, "/var/run") {
		return true
	}
	switch fsType {
	case "autofs", "devfs", "devtmpfs", "fdesc", "proc", "procfs", "pstore", "securityfs", "sysfs", "tmpfs":
		return true
	}
	return false
}

func skipNetworkInterface(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "lo" || name == "lo0" {
		return true
	}
	prefixes := []string{"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "utun", "tun", "tap", "bridge"}
	for _, prefix := range prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func collectConnections() protocol.ConnectionStats {
	var stats protocol.ConnectionStats
	readTCPStats("/proc/net/tcp", &stats)
	readTCPStats("/proc/net/tcp6", &stats)
	stats.UDPTotal += countNetRows("/proc/net/udp")
	stats.UDPTotal += countNetRows("/proc/net/udp6")
	return stats
}

func readTCPStats(path string, stats *protocol.ConnectionStats) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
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
		stats.TCPTotal++
		switch fields[3] {
		case "0A":
			stats.TCPListen++
		case "01":
			stats.TCPEstablished++
		}
	}
}

func countNetRows(path string) int {
	file, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer file.Close()
	count := 0
	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo > 1 && strings.TrimSpace(scanner.Text()) != "" {
			count++
		}
	}
	return count
}

func countProcesses() int {
	pids, err := linuxfs.ListNumericProcDirs()
	if err != nil {
		return 0
	}
	return len(pids)
}

func skipFSType(fsType string) bool {
	switch fsType {
	case "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "securityfs", "cgroup", "cgroup2", "pstore", "bpf", "tracefs", "debugfs", "overlay", "squashfs", "autofs", "mqueue", "hugetlbfs", "rpc_pipefs", "configfs", "fusectl":
		return true
	default:
		return false
	}
}

func parseUint(value string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	return n
}

func percent(value, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(value) / float64(total) * 100
}

func appendError(base string, err error) string {
	if err == nil {
		return base
	}
	if base == "" {
		return err.Error()
	}
	return base + "; " + err.Error()
}

func isProcDir(path string) bool {
	_, err := strconv.Atoi(filepath.Base(path))
	return err == nil
}
