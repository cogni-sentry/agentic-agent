package telemetry

import "context"

type transparentConnectionResolver interface {
	LookupTransparentConnection(
		ctx context.Context,
		sourceEndpoint string,
		interceptEndpoint string,
		originalTarget string,
	) (ProcessInfo, error)
}

type processResolverChain struct {
	primary  any
	fallback ProcessResolver
}

// NewProcessResolverChain prefers metadata attached by a native network
// backend (for example an allowed eBPF proxy origin record) and falls back to
// the generic kernel process resolver when that metadata is unavailable.
func NewProcessResolverChain(
	primary any,
	fallback ProcessResolver,
) ProcessResolver {
	if primary == nil {
		return fallback
	}
	if fallback == nil {
		if resolver, ok := primary.(ProcessResolver); ok {
			return resolver
		}
	}
	return &processResolverChain{primary: primary, fallback: fallback}
}

func (chain *processResolverChain) Lookup(
	ctx context.Context,
	endpoint string,
) (ProcessInfo, error) {
	if primary, ok := chain.primary.(ProcessResolver); ok {
		process, err := primary.Lookup(ctx, endpoint)
		if err == nil && process.PID > 0 {
			return process, nil
		}
	}
	if ctx.Err() != nil {
		return ProcessInfo{}, ctx.Err()
	}
	return chain.fallback.Lookup(ctx, endpoint)
}

func (chain *processResolverChain) LookupConnection(
	ctx context.Context,
	sourceEndpoint string,
	destinationEndpoint string,
) (ProcessInfo, error) {
	if primary, ok := chain.primary.(ConnectionProcessResolver); ok {
		process, err := primary.LookupConnection(ctx, sourceEndpoint, destinationEndpoint)
		if err == nil && process.PID > 0 {
			return process, nil
		}
		if ctx.Err() != nil {
			return ProcessInfo{}, ctx.Err()
		}
	}
	if fallback, ok := chain.fallback.(ConnectionProcessResolver); ok {
		return fallback.LookupConnection(ctx, sourceEndpoint, destinationEndpoint)
	}
	return chain.fallback.Lookup(ctx, sourceEndpoint)
}

func (chain *processResolverChain) LookupTransparentConnection(
	ctx context.Context,
	sourceEndpoint string,
	interceptEndpoint string,
	originalTarget string,
) (ProcessInfo, error) {
	if primary, ok := chain.primary.(transparentConnectionResolver); ok {
		process, err := primary.LookupTransparentConnection(
			ctx,
			sourceEndpoint,
			interceptEndpoint,
			originalTarget,
		)
		if err == nil && process.PID > 0 {
			return process, nil
		}
		if ctx.Err() != nil {
			return ProcessInfo{}, ctx.Err()
		}
	}
	if fallback, ok := chain.fallback.(transparentConnectionResolver); ok {
		return fallback.LookupTransparentConnection(
			ctx,
			sourceEndpoint,
			interceptEndpoint,
			originalTarget,
		)
	}
	if fallback, ok := chain.fallback.(ConnectionProcessResolver); ok {
		return fallback.LookupConnection(ctx, sourceEndpoint, originalTarget)
	}
	return chain.fallback.Lookup(ctx, sourceEndpoint)
}
