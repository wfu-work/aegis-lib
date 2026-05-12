package security

import (
	"context"

	"aegis-lib/protocol"
)

type Checker interface {
	Check(ctx context.Context, task protocol.SecurityCheckTask) (*protocol.SecurityCheckResult, error)
}
