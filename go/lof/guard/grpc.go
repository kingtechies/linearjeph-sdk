package guard

import (
	"context"
	"fmt"
	"time"
)

// gRPC without a gRPC dependency. These types have the same shape as grpc.UnaryHandler, grpc.UnaryServerInfo and
// grpc.UnaryServerInterceptor, so adapting is a few lines in your own code (this package imports no grpc module):
//
//	ic := guard.AssessInterceptor(guard.GRPCAssessConfig{Assess: client.Lof.Assess, Build: build})
//	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
//		res, err := ic(ctx, req, &guard.UnaryServerInfo{Server: info.Server, FullMethod: info.FullMethod}, guard.UnaryHandler(h))
//		var denied *guard.DeniedError
//		if errors.As(err, &denied) {
//			return nil, status.Error(codes.Code(denied.GRPCCode()), denied.Error())
//		}
//		return res, err
//	}))

// UnaryHandler mirrors grpc.UnaryHandler.
type UnaryHandler func(ctx context.Context, req any) (any, error)

// UnaryServerInfo mirrors grpc.UnaryServerInfo.
type UnaryServerInfo struct {
	Server     any
	FullMethod string
}

// UnaryServerInterceptor mirrors grpc.UnaryServerInterceptor.
type UnaryServerInterceptor func(ctx context.Context, req any, info *UnaryServerInfo, handler UnaryHandler) (any, error)

// AssessFunc is a context-aware assess call; products.Lof.Assess has this shape.
type AssessFunc func(ctx context.Context, req JSON) (JSON, error)

// DeniedError is returned when assess denies a call or asks for step-up.
type DeniedError struct {
	Decision   string // deny or step_up
	Method     string
	Assessment JSON
}

func (e *DeniedError) Error() string {
	if e.Decision == "step_up" {
		return "additional verification required"
	}
	return "request refused by security policy"
}

// GRPCCode is the numeric gRPC status code to answer with: 7 (PermissionDenied) for deny, 9 (FailedPrecondition) for
// step_up, 14 (Unavailable) when the guard failed closed.
func (e *DeniedError) GRPCCode() uint32 {
	switch e.Decision {
	case "step_up":
		return 9
	case "unavailable":
		return 14
	}
	return 7
}

// GRPCAssessConfig configures AssessInterceptor.
type GRPCAssessConfig struct {
	Assess AssessFunc
	// Build makes the assess request for a call; return false to let the call through unchecked (read-only methods).
	Build func(ctx context.Context, fullMethod string, req any) (JSON, bool)
	// Timeout for the assess call; default 800 ms.
	Timeout time.Duration
	// FailClosed refuses the call (code 14) when assess fails; default fail open.
	FailClosed bool
	// OnError and OnReview observe failures and review decisions.
	OnError  func(method string, err error)
	OnReview func(ctx context.Context, method string, assessment JSON)
}

// AssessInterceptor returns a unary interceptor that scores each call with assess before the handler runs. The caller's
// context is passed on, so cancellation and deadlines propagate and the assess call never outlives the RPC.
func AssessInterceptor(cfg GRPCAssessConfig) UnaryServerInterceptor {
	to := cfg.Timeout
	if to <= 0 {
		to = 800 * time.Millisecond
	}
	return func(ctx context.Context, req any, info *UnaryServerInfo, handler UnaryHandler) (any, error) {
		method := ""
		if info != nil {
			method = info.FullMethod
		}
		if cfg.Assess == nil || cfg.Build == nil {
			return handler(ctx, req)
		}
		body, ok := cfg.Build(ctx, method, req)
		if !ok || body == nil {
			return handler(ctx, req)
		}
		actx, cancel := context.WithTimeout(ctx, to)
		res, err := cfg.Assess(actx, body)
		cancel()
		if err != nil {
			if cfg.OnError != nil {
				cfg.OnError(method, err)
			}
			if cfg.FailClosed {
				return nil, &DeniedError{Decision: "unavailable", Method: method}
			}
			return handler(ctx, req)
		}
		switch d, _ := res["decision"].(string); d {
		case "deny", "step_up":
			return nil, &DeniedError{Decision: d, Method: method, Assessment: res}
		case "review":
			if cfg.OnReview != nil {
				cfg.OnReview(ctx, method, res)
			}
		}
		return handler(ctx, req)
	}
}

func (e *DeniedError) String() string { return fmt.Sprintf("%s: %s", e.Method, e.Decision) }
