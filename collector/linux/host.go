package linux

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"aegis-lib/internal/linuxfs"
	"aegis-lib/protocol"
)

type HostCollector struct{}

func NewHostCollector() *HostCollector {
	return &HostCollector{}
}

func (c *HostCollector) CollectHost(ctx context.Context) (*protocol.HostInfo, error) {
	start := time.Now()
	host := &protocol.HostInfo{
		OS:          "linux",
		Arch:        runtime.GOARCH,
		CollectedAt: start,
	}

	if err := ctx.Err(); err != nil {
		host.CollectError = err.Error()
		return host, err
	}
	if hostname, err := os.Hostname(); err == nil {
		host.Hostname = hostname
	}
	if release, err := linuxfs.ReadKeyValueFile("/etc/os-release", "="); err == nil {
		host.OSVersion = firstNonEmpty(release["PRETTY_NAME"], release["NAME"])
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		host.Kernel = strings.TrimSpace(string(b))
	}
	if uptime, err := linuxfs.ReadUptime(); err == nil {
		host.Uptime = uptime
		host.BootTime = time.Now().Add(-uptime)
	}
	if mem, err := linuxfs.ReadMemInfo(); err == nil {
		host.MemoryTotal = mem["MemTotal"]
	}
	model, cores := readCPUInfo()
	host.CPUModel = model
	host.CPUCores = cores
	host.Interfaces = readInterfaces()
	for _, iface := range host.Interfaces {
		host.IPs = append(host.IPs, iface.Addresses...)
	}
	host.CollectCost = time.Since(start)
	return host, nil
}

func readCPUInfo() (string, int) {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "", runtime.NumCPU()
	}
	model := ""
	cores := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "processor") {
			cores++
			continue
		}
		if model == "" && strings.HasPrefix(line, "model name") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				model = strings.TrimSpace(parts[1])
			}
		}
	}
	if cores == 0 {
		cores = runtime.NumCPU()
	}
	return model, cores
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

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func atoi(value string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(value))
	return n
}
