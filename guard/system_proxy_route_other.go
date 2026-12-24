//go:build !darwin && !windows

package main

import "context"

func platformLocalProxyRouteMatcher(context.Context, string, string) func(string, string) bool {
	return nil
}
