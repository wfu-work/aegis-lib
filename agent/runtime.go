package agent

import (
	"context"
	"errors"
	"sync"
	"time"

	"aegis-lib/collector"
	"aegis-lib/protocol"
	"aegis-lib/transport"
)

type Runtime struct {
	Config          Config
	HostCollector   collector.HostCollector
	MetricCollector collector.MetricCollector
	Client          transport.Client

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewRuntime(cfg Config, host collector.HostCollector, metrics collector.MetricCollector, client transport.Client) *Runtime {
	return &Runtime{
		Config:          cfg.WithDefaults(),
		HostCollector:   host,
		MetricCollector: metrics,
		Client:          client,
	}
}

func (r *Runtime) Start(ctx context.Context) error {
	if r.HostCollector == nil {
		return errors.New("agent runtime requires host collector")
	}
	if r.MetricCollector == nil {
		return errors.New("agent runtime requires metric collector")
	}
	if r.Client == nil {
		return errors.New("agent runtime requires transport client")
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.wg.Add(2)
	go r.heartbeatLoop(runCtx)
	go r.metricLoop(runCtx)
	return nil
}

func (r *Runtime) Stop(ctx context.Context) error {
	if r.cancel != nil {
		r.cancel()
	}
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

func (r *Runtime) heartbeatLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.Config.HeartbeatPeriod)
	defer ticker.Stop()
	r.sendHeartbeat(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.sendHeartbeat(ctx)
		}
	}
}

func (r *Runtime) metricLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.Config.MetricPeriod)
	defer ticker.Stop()
	r.sendMetric(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.sendMetric(ctx)
		}
	}
}

func (r *Runtime) sendHeartbeat(ctx context.Context) {
	start := time.Now()
	host, err := r.HostCollector.CollectHost(ctx)
	heartbeat := protocol.Heartbeat{
		Type:        protocol.MessageTypeHeartbeat,
		AgentID:     r.Config.AgentID,
		Timestamp:   time.Now(),
		Agent:       protocol.AgentInfo{Version: r.Config.Version},
		CollectCost: time.Since(start),
	}
	if host != nil {
		heartbeat.Host = *host
	}
	if err != nil {
		heartbeat.Error = err.Error()
	}
	_ = r.Client.Send(ctx, r.Config.HeartbeatPath, heartbeat)
}

func (r *Runtime) sendMetric(ctx context.Context) {
	sample, err := r.MetricCollector.Collect(ctx)
	if sample == nil {
		sample = &protocol.MetricSample{
			Type:      protocol.MessageTypeMetricSample,
			AgentID:   r.Config.AgentID,
			Timestamp: time.Now(),
		}
	}
	if sample.AgentID == "" {
		sample.AgentID = r.Config.AgentID
	}
	if err != nil {
		sample.Error = err.Error()
	}
	_ = r.Client.Send(ctx, r.Config.MetricPath, sample)
}
