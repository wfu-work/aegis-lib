package gopsutil

import (
	"context"
	"net"
	"os"
	"runtime"
	"time"

	"aegis-lib/protocol"

	gocpu "github.com/shirou/gopsutil/v4/cpu"
	gohost "github.com/shirou/gopsutil/v4/host"
	gomem "github.com/shirou/gopsutil/v4/mem"
)

type HostCollector struct{}

func NewHostCollector() *HostCollector {
	return &HostCollector{}
}

func (c *HostCollector) CollectHost(ctx context.Context) (*protocol.HostInfo, error) {
	start := time.Now()
	host := &protocol.HostInfo{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		CPUCores:    runtime.NumCPU(),
		CollectedAt: start,
	}
	if err := ctx.Err(); err != nil {
		host.CollectError = err.Error()
		return host, err
	}
	if hostname, err := os.Hostname(); err == nil {
		host.Hostname = hostname
	}
	if info, err := gohost.InfoWithContext(ctx); err == nil && info != nil {
		host.OS = info.OS
		host.OSVersion = info.PlatformVersion
		host.Kernel = info.KernelVersion
		if info.Uptime > 0 {
			host.Uptime = time.Duration(info.Uptime) * time.Second
			host.BootTime = time.Now().Add(-host.Uptime)
		}
	}
	if infos, err := gocpu.InfoWithContext(ctx); err == nil && len(infos) > 0 {
		host.CPUModel = infos[0].ModelName
	}
	if cores, err := gocpu.CountsWithContext(ctx, true); err == nil && cores > 0 {
		host.CPUCores = cores
	}
	if memory, err := gomem.VirtualMemoryWithContext(ctx); err == nil && memory != nil {
		host.MemoryTotal = memory.Total
	}
	host.Interfaces = readInterfaces()
	for _, iface := range host.Interfaces {
		host.IPs = append(host.IPs, iface.Addresses...)
	}
	host.CollectCost = time.Since(start)
	return host, nil
}

func readInterfaces() []protocol.NetInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]protocol.NetInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || skipNetworkInterface(iface.Name) {
			continue
		}
		item := protocol.NetInterface{Name: iface.Name, HardwareAddr: iface.HardwareAddr.String()}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			item.Addresses = append(item.Addresses, addr.String())
		}
		out = append(out, item)
	}
	return out
}
