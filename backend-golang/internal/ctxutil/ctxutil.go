package ctxutil

import (
	"context"
	"time"
)

type ctxKey string

const (
	reqIDKey       ctxKey = "request_id"
	traceIDKey     ctxKey = "trace_id"
	traceParentKey ctxKey = "traceparent"
	actorKey       ctxKey = "actor_context"
)

// ActorContext holds authenticated principal metadata propagated through UserContext.
type ActorContext struct {
	SessionID        string
	SessionCreatedAt time.Time
	UserID           string
	TenantID         string
	MembershipID     string
	ActorType        string // "customer" | "workforce" | "service"
	Role             string
	DeviceID         string
	KYCStatus          string
	RiskScore          int
	AuthVersion        int64
	AuthZMemberVersion int64
	AuthZTenantVersion int64
	MFAVerifiedAt      *time.Time
	CoolingOffUntil  *time.Time
	Scopes           []string
	IsLimitedToken   bool
}

func WithRequestID(ctx context.Context, reqID string) context.Context {
	return context.WithValue(ctx, reqIDKey, reqID)
}

func GetRequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if str, ok := ctx.Value(reqIDKey).(string); ok {
		return str
	}
	return ""
}

func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceIDKey, traceID)
}

func GetTraceID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if str, ok := ctx.Value(traceIDKey).(string); ok {
		return str
	}
	return ""
}

func WithTraceParent(ctx context.Context, tp string) context.Context {
	return context.WithValue(ctx, traceParentKey, tp)
}

func GetTraceParent(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if str, ok := ctx.Value(traceParentKey).(string); ok {
		return str
	}
	return ""
}

func WithActor(ctx context.Context, actor ActorContext) context.Context {
	return context.WithValue(ctx, actorKey, actor)
}

func GetActor(ctx context.Context) (ActorContext, bool) {
	if ctx == nil {
		return ActorContext{}, false
	}
	actor, ok := ctx.Value(actorKey).(ActorContext)
	return actor, ok
}
