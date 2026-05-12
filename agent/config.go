package agent

import "time"

type Config struct {
	AgentID         string
	ServerURL       string
	Token           string
	Version         string
	HeartbeatPath   string
	MetricPath      string
	HeartbeatPeriod time.Duration
	MetricPeriod    time.Duration
}

func (c Config) WithDefaults() Config {
	if c.Version == "" {
		c.Version = "0.1.0"
	}
	if c.HeartbeatPath == "" {
		c.HeartbeatPath = "/api/agent/heartbeat"
	}
	if c.MetricPath == "" {
		c.MetricPath = "/api/agent/metrics"
	}
	if c.HeartbeatPeriod <= 0 {
		c.HeartbeatPeriod = 30 * time.Second
	}
	if c.MetricPeriod <= 0 {
		c.MetricPeriod = 60 * time.Second
	}
	return c
}
