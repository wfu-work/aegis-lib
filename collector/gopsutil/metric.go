package gopsutil

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"time"

	"aegis-lib/protocol"

	gocpu "github.com/shirou/gopsutil/v4/cpu"
	godisk "github.com/shirou/gopsutil/v4/disk"
	goload "github.com/shirou/gopsutil/v4/load"
	gomem "github.com/shirou/gopsutil/v4/mem"
	gonet "github.com/shirou/gopsutil/v4/net"
	goprocess "github.com/shirou/gopsutil/v4/process"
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
	cpuMetric, err := collectCPU(ctx)
	sample.CPU = cpuMetric
	if err != nil {
		sample.Error = appendMetricError(sample.Error, err)
	}
	memory, swap, err := collectMemory(ctx)
	sample.Memory = memory
	sample.Swap = swap
	if err != nil {
		sample.Error = appendMetricError(sample.Error, err)
	}
	disks, err := collectDisks(ctx)
	sample.Disks = disks
	if err != nil {
		sample.Error = appendMetricError(sample.Error, err)
	}
	networks, err := collectNetworks(ctx)
	sample.Networks = networks
	if err != nil {
		sample.Error = appendMetricError(sample.Error, err)
	}
	connections, err := collectConnections(ctx)
	sample.Connections = connections
	if err != nil {
		sample.Error = appendMetricError(sample.Error, err)
	}
	if pids, err := goprocess.PidsWithContext(ctx); err != nil {
		sample.Error = appendMetricError(sample.Error, err)
	} else {
		sample.Processes.Total = len(pids)
	}
	sample.CollectCost = time.Since(start)
	return sample, nil
}

func collectCPU(ctx context.Context) (protocol.CPUMetric, error) {
	start := time.Now()
	var metric protocol.CPUMetric
	var outErr string
	infos, infoErr := gocpu.InfoWithContext(ctx)
	outErr = appendMetricError(outErr, infoErr)
	if len(infos) > 0 {
		metric.Model = infos[0].ModelName
	}
	cores, coresErr := gocpu.CountsWithContext(ctx, true)
	outErr = appendMetricError(outErr, coresErr)
	if cores > 0 {
		metric.Cores = cores
	}
	percent, percentErr := gocpu.PercentWithContext(ctx, 250*time.Millisecond, false)
	outErr = appendMetricError(outErr, percentErr)
	if len(percent) > 0 {
		metric.Usage = percent[0]
	}
	if avg, err := goload.AvgWithContext(ctx); err == nil && avg != nil {
		metric.Load1 = avg.Load1
		metric.Load5 = avg.Load5
		metric.Load15 = avg.Load15
	} else if err != nil {
		outErr = appendMetricError(outErr, err)
	}
	metric.SampledAt = time.Now()
	metric.SampleDelta = time.Since(start)
	return metric, errorFromString(outErr)
}

func collectMemory(ctx context.Context) (protocol.MemoryMetric, protocol.SwapMetric, error) {
	var outErr string
	var memory protocol.MemoryMetric
	if vm, err := gomem.VirtualMemoryWithContext(ctx); err != nil {
		outErr = appendMetricError("", err)
	} else if vm != nil {
		memory = protocol.MemoryMetric{
			Total:       vm.Total,
			Available:   vm.Available,
			Used:        vm.Used,
			UsedPercent: vm.UsedPercent,
		}
	}
	var swap protocol.SwapMetric
	if sm, err := gomem.SwapMemoryWithContext(ctx); err != nil {
		outErr = appendMetricError(outErr, err)
	} else if sm != nil {
		swap = protocol.SwapMetric{
			Total:       sm.Total,
			Used:        sm.Used,
			Free:        sm.Free,
			UsedPercent: sm.UsedPercent,
		}
	}
	return memory, swap, errorFromString(outErr)
}

func collectDisks(ctx context.Context) ([]protocol.DiskMetric, error) {
	partitions, err := godisk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil, err
	}
	disks := make([]protocol.DiskMetric, 0, len(partitions))
	seen := map[string]bool{}
	var outErr string
	for _, partition := range partitions {
		if partition.Mountpoint == "" || seen[partition.Mountpoint] || skipDiskMount(partition.Device, partition.Mountpoint, partition.Fstype) {
			continue
		}
		seen[partition.Mountpoint] = true
		usage, err := godisk.UsageWithContext(ctx, partition.Mountpoint)
		if err != nil {
			outErr = appendMetricError(outErr, err)
			continue
		}
		disks = append(disks, protocol.DiskMetric{
			Device:       partition.Device,
			Mountpoint:   partition.Mountpoint,
			FSType:       firstNonEmpty(partition.Fstype, usage.Fstype),
			Total:        usage.Total,
			Free:         usage.Free,
			Used:         usage.Used,
			UsedPercent:  usage.UsedPercent,
			InodesTotal:  usage.InodesTotal,
			InodesFree:   usage.InodesFree,
			InodesUsed:   usage.InodesUsed,
			InodePercent: usage.InodesUsedPercent,
		})
	}
	return disks, errorFromString(outErr)
}

func collectNetworks(ctx context.Context) ([]protocol.NetworkMetric, error) {
	counters, err := gonet.IOCountersWithContext(ctx, true)
	if err != nil {
		return nil, err
	}
	networks := make([]protocol.NetworkMetric, 0, len(counters))
	for _, counter := range counters {
		if skipNetworkInterface(counter.Name) {
			continue
		}
		networks = append(networks, protocol.NetworkMetric{
			Name:      counter.Name,
			RxBytes:   counter.BytesRecv,
			TxBytes:   counter.BytesSent,
			RxPackets: counter.PacketsRecv,
			TxPackets: counter.PacketsSent,
			RxErrors:  counter.Errin,
			TxErrors:  counter.Errout,
			RxDropped: counter.Dropin,
			TxDropped: counter.Dropout,
		})
	}
	return networks, nil
}

func skipDiskMount(device, mountpoint, fsType string) bool {
	fsType = strings.ToLower(strings.TrimSpace(fsType))
	mountpoint = strings.TrimSpace(mountpoint)
	device = strings.TrimSpace(device)
	if mountpoint == "" || device == "" {
		return true
	}
	switch fsType {
	case "autofs", "devfs", "devtmpfs", "fdesc", "proc", "procfs", "pstore", "securityfs", "sysfs", "tmpfs":
		return true
	}
	if strings.HasPrefix(mountpoint, "/dev") ||
		strings.HasPrefix(mountpoint, "/proc") ||
		strings.HasPrefix(mountpoint, "/run") ||
		strings.HasPrefix(mountpoint, "/sys") ||
		strings.HasPrefix(mountpoint, "/var/run") {
		return true
	}
	if strings.HasPrefix(mountpoint, "/System/Volumes/") &&
		mountpoint != "/System/Volumes/Data" &&
		!strings.HasPrefix(mountpoint, "/System/Volumes/Data/") {
		return true
	}
	return false
}

func skipNetworkInterface(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "lo" || name == "lo0" {
		return true
	}
	prefixes := []string{
		"awdl", "llw", "utun", "gif", "stf", "anpi", "ap", "p2p", "bridge",
		"docker", "br-", "veth", "virbr", "vmnet", "vboxnet",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func collectConnections(ctx context.Context) (protocol.ConnectionStats, error) {
	connections, err := gonet.ConnectionsMaxWithoutUidsWithContext(ctx, "all", 4096)
	if err != nil {
		return protocol.ConnectionStats{}, err
	}
	var stats protocol.ConnectionStats
	for _, connection := range connections {
		switch connection.Type {
		case syscall.SOCK_STREAM:
			stats.TCPTotal++
			switch strings.ToUpper(connection.Status) {
			case "LISTEN":
				stats.TCPListen++
			case "ESTABLISHED":
				stats.TCPEstablished++
			}
		case syscall.SOCK_DGRAM:
			stats.UDPTotal++
		}
	}
	return stats, nil
}

func appendMetricError(base string, err error) string {
	if err == nil {
		return base
	}
	if isUnsupportedMetricError(err) {
		return base
	}
	if base == "" {
		return err.Error()
	}
	return base + "; " + err.Error()
}

func isUnsupportedMetricError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not implemented yet")
}

func errorFromString(value string) error {
	if value == "" {
		return nil
	}
	return errors.New(value)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
