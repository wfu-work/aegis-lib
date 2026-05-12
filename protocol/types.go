package protocol

import (
	"encoding/json"
	"time"
)

const (
	MessageTypeHeartbeat      = "heartbeat"
	MessageTypeMetricSample   = "metric_sample"
	MessageTypeProbeTask      = "probe_task"
	MessageTypeProbeResult    = "probe_result"
	MessageTypeSecurityTask   = "security_task"
	MessageTypeSecurityResult = "security_result"
	MessageTypeAssetSnapshot  = "asset_snapshot"
	MessageTypeFileSnapshot   = "file_snapshot"
	MessageTypeServerCommand  = "server_command"
	ProbeTypeHTTP             = "http"
	ProbeTypeTCP              = "tcp"
	ProbeTypeICMP             = "icmp"
	RiskCritical              = "critical"
	RiskHigh                  = "high"
	RiskMedium                = "medium"
	RiskLow                   = "low"
	RiskInfo                  = "info"
)

type Envelope struct {
	Type      string          `json:"type"`
	AgentID   string          `json:"agent_id,omitempty"`
	RequestID string          `json:"request_id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

type HostInfo struct {
	Hostname     string         `json:"hostname"`
	OS           string         `json:"os"`
	OSVersion    string         `json:"os_version"`
	Kernel       string         `json:"kernel"`
	Arch         string         `json:"arch"`
	Uptime       time.Duration  `json:"uptime"`
	BootTime     time.Time      `json:"boot_time"`
	IPs          []string       `json:"ips"`
	Interfaces   []NetInterface `json:"interfaces"`
	CPUModel     string         `json:"cpu_model"`
	CPUCores     int            `json:"cpu_cores"`
	MemoryTotal  uint64         `json:"memory_total"`
	CollectedAt  time.Time      `json:"collected_at"`
	CollectCost  time.Duration  `json:"collect_cost"`
	CollectError string         `json:"collect_error,omitempty"`
}

type NetInterface struct {
	Name         string   `json:"name"`
	HardwareAddr string   `json:"hardware_addr,omitempty"`
	Addresses    []string `json:"addresses"`
}

type AgentInfo struct {
	Version string `json:"version"`
}

type Heartbeat struct {
	Type        string        `json:"type"`
	AgentID     string        `json:"agent_id"`
	Timestamp   time.Time     `json:"timestamp"`
	Host        HostInfo      `json:"host"`
	Agent       AgentInfo     `json:"agent"`
	CollectCost time.Duration `json:"collect_cost"`
	Error       string        `json:"error,omitempty"`
}

type MetricSample struct {
	Type        string          `json:"type"`
	AgentID     string          `json:"agent_id"`
	Timestamp   time.Time       `json:"timestamp"`
	CPU         CPUMetric       `json:"cpu"`
	Memory      MemoryMetric    `json:"memory"`
	Swap        SwapMetric      `json:"swap"`
	Disks       []DiskMetric    `json:"disks"`
	Networks    []NetworkMetric `json:"networks"`
	Connections ConnectionStats `json:"connections"`
	Processes   ProcessStats    `json:"processes"`
	CollectCost time.Duration   `json:"collect_cost"`
	Error       string          `json:"error,omitempty"`
}

type CPUMetric struct {
	Model       string        `json:"model"`
	Cores       int           `json:"cores"`
	Usage       float64       `json:"usage"`
	Load1       float64       `json:"load1"`
	Load5       float64       `json:"load5"`
	Load15      float64       `json:"load15"`
	SampledAt   time.Time     `json:"sampled_at"`
	SampleDelta time.Duration `json:"sample_delta"`
}

type MemoryMetric struct {
	Total       uint64  `json:"total"`
	Available   uint64  `json:"available"`
	Used        uint64  `json:"used"`
	UsedPercent float64 `json:"used_percent"`
}

type SwapMetric struct {
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Free        uint64  `json:"free"`
	UsedPercent float64 `json:"used_percent"`
}

type DiskMetric struct {
	Device       string  `json:"device"`
	Mountpoint   string  `json:"mountpoint"`
	FSType       string  `json:"fs_type"`
	Total        uint64  `json:"total"`
	Free         uint64  `json:"free"`
	Used         uint64  `json:"used"`
	UsedPercent  float64 `json:"used_percent"`
	InodesTotal  uint64  `json:"inodes_total"`
	InodesFree   uint64  `json:"inodes_free"`
	InodesUsed   uint64  `json:"inodes_used"`
	InodePercent float64 `json:"inode_percent"`
}

type NetworkMetric struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	TxPackets uint64 `json:"tx_packets"`
	RxErrors  uint64 `json:"rx_errors"`
	TxErrors  uint64 `json:"tx_errors"`
	RxDropped uint64 `json:"rx_dropped"`
	TxDropped uint64 `json:"tx_dropped"`
}

type ConnectionStats struct {
	TCPListen      int `json:"tcp_listen"`
	TCPEstablished int `json:"tcp_established"`
	TCPTotal       int `json:"tcp_total"`
	UDPTotal       int `json:"udp_total"`
}

type ProcessStats struct {
	Total int `json:"total"`
}

type ProbeTask struct {
	ID             string            `json:"id"`
	Type           string            `json:"type"`
	Target         string            `json:"target"`
	Method         string            `json:"method,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	Keyword        string            `json:"keyword,omitempty"`
	ExpectedStatus int               `json:"expected_status,omitempty"`
	Timeout        time.Duration     `json:"timeout"`
	Count          int               `json:"count,omitempty"`
}

type ProbeResult struct {
	Type              string        `json:"type"`
	AgentID           string        `json:"agent_id,omitempty"`
	TaskID            string        `json:"task_id"`
	ProbeType         string        `json:"probe_type"`
	Target            string        `json:"target"`
	Success           bool          `json:"success"`
	StatusCode        int           `json:"status_code,omitempty"`
	Latency           time.Duration `json:"latency"`
	LatencyMS         int64         `json:"latency_ms"`
	KeywordMatched    bool          `json:"keyword_matched,omitempty"`
	CertNotAfter      *time.Time    `json:"cert_not_after,omitempty"`
	CertExpireDays    *int          `json:"cert_expire_days,omitempty"`
	PacketsSent       int           `json:"packets_sent,omitempty"`
	PacketsReceived   int           `json:"packets_received,omitempty"`
	PacketLossPercent float64       `json:"packet_loss_percent,omitempty"`
	Error             string        `json:"error,omitempty"`
	Timestamp         time.Time     `json:"timestamp"`
}

type AssetSnapshot struct {
	Type        string         `json:"type"`
	AgentID     string         `json:"agent_id,omitempty"`
	Timestamp   time.Time      `json:"timestamp"`
	Ports       []PortInfo     `json:"ports"`
	Processes   []ProcessInfo  `json:"processes"`
	Users       []UserInfo     `json:"users"`
	Services    []ServiceInfo  `json:"services"`
	CronEntries []CronEntry    `json:"cron_entries"`
	Interfaces  []NetInterface `json:"interfaces"`
	Disks       []DiskMetric   `json:"disks"`
	Error       string         `json:"error,omitempty"`
}

type PortInfo struct {
	Protocol  string `json:"protocol"`
	LocalAddr string `json:"local_addr"`
	State     string `json:"state"`
}

type ProcessInfo struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid,omitempty"`
	User    string `json:"user,omitempty"`
	Command string `json:"command"`
	State   string `json:"state,omitempty"`
}

type UserInfo struct {
	Name  string `json:"name"`
	UID   string `json:"uid"`
	GID   string `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

type ServiceInfo struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Enabled string `json:"enabled,omitempty"`
}

type CronEntry struct {
	User    string `json:"user,omitempty"`
	Source  string `json:"source"`
	Command string `json:"command"`
}

type SecurityCheckTask struct {
	ID      string   `json:"id"`
	RuleIDs []string `json:"rule_ids,omitempty"`
}

type SecurityCheckResult struct {
	Type      string            `json:"type"`
	AgentID   string            `json:"agent_id,omitempty"`
	TaskID    string            `json:"task_id,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Findings  []SecurityFinding `json:"findings"`
	Error     string            `json:"error,omitempty"`
}

type SecurityFinding struct {
	RuleID       string `json:"rule_id"`
	RuleName     string `json:"rule_name"`
	Risk         string `json:"risk"`
	Matched      bool   `json:"matched"`
	Detail       string `json:"detail,omitempty"`
	Suggestion   string `json:"suggestion,omitempty"`
	CollectError string `json:"collect_error,omitempty"`
}

type FileSnapshot struct {
	Type      string       `json:"type"`
	AgentID   string       `json:"agent_id,omitempty"`
	Timestamp time.Time    `json:"timestamp"`
	Root      string       `json:"root"`
	Files     []FileRecord `json:"files"`
	Error     string       `json:"error,omitempty"`
}

type FileRecord struct {
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Mode      string    `json:"mode"`
	ModTime   time.Time `json:"mod_time"`
	SHA256    string    `json:"sha256,omitempty"`
	IsDir     bool      `json:"is_dir"`
	ScanError string    `json:"scan_error,omitempty"`
}
