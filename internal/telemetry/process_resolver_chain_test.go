package telemetry

import (
	"context"
	"errors"
	"testing"
)

type chainFastResolver struct {
	process ProcessInfo
	err     error
}

func (resolver chainFastResolver) LookupTransparentConnection(
	context.Context,
	string,
	string,
	string,
) (ProcessInfo, error) {
	return resolver.process, resolver.err
}

type chainFallbackResolver struct {
	calls   int
	process ProcessInfo
}

func (resolver *chainFallbackResolver) Lookup(
	context.Context,
	string,
) (ProcessInfo, error) {
	resolver.calls++
	return resolver.process, nil
}

func (resolver *chainFallbackResolver) LookupTransparentConnection(
	context.Context,
	string,
	string,
	string,
) (ProcessInfo, error) {
	resolver.calls++
	return resolver.process, nil
}

func TestProcessResolverChainFallsBackWhenBackendMetadataIsUnavailable(t *testing.T) {
	fallback := &chainFallbackResolver{process: ProcessInfo{PID: 202}}
	chain := NewProcessResolverChain(
		chainFastResolver{err: ErrProcessLookupPending},
		fallback,
	)
	process, err := chain.(transparentConnectionResolver).LookupTransparentConnection(
		context.Background(),
		"127.0.0.1:41000",
		"127.0.0.1:18082",
		"example.com:443",
	)
	if err != nil || process.PID != 202 || fallback.calls != 1 {
		t.Fatalf("fallback process = %#v, %v, calls=%d", process, err, fallback.calls)
	}

	fallback = &chainFallbackResolver{process: ProcessInfo{PID: 909}}
	chain = NewProcessResolverChain(
		chainFastResolver{process: ProcessInfo{PID: 101}},
		fallback,
	)
	process, err = chain.(transparentConnectionResolver).LookupTransparentConnection(
		context.Background(),
		"127.0.0.1:41001",
		"127.0.0.1:18082",
		"example.com:443",
	)
	if err != nil || process.PID != 101 || fallback.calls != 0 {
		t.Fatalf("primary process = %#v, %v, fallback calls=%d", process, err, fallback.calls)
	}
}

func TestProcessResolverChainPropagatesCancellationBeforeFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fallback := &chainFallbackResolver{process: ProcessInfo{PID: 303}}
	chain := NewProcessResolverChain(
		chainFastResolver{err: errors.New("primary unavailable")},
		fallback,
	)
	if _, err := chain.Lookup(ctx, "127.0.0.1:41002"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup error = %v", err)
	}
	if fallback.calls != 0 {
		t.Fatalf("fallback calls = %d after context cancellation", fallback.calls)
	}
}
