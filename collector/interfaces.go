package collector

import (
	"context"

	"aegis-lib/protocol"
)

type HostCollector interface {
	CollectHost(ctx context.Context) (*protocol.HostInfo, error)
}

type MetricCollector interface {
	Collect(ctx context.Context) (*protocol.MetricSample, error)
}

type AssetCollector interface {
	CollectAssets(ctx context.Context) (*protocol.AssetSnapshot, error)
}
