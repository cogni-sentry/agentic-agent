// Package aimatchbridge adapts already-decoded terminal AI content structures
// to the shared deterministic matcher. It never derives one capture from a
// request/response pair.
package aimatchbridge

import (
	"fmt"
	"strings"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/telemetry"
)

func FromStructure(
	captureID string,
	direction aimatch.Direction,
	protocol string,
	structure *telemetry.AIContentStructure,
	sourceComplete bool,
	incompleteReason string,
) aimatch.Result {
	capture := aimatch.Capture{
		ID: captureID, Direction: direction, Protocol: protocol,
		Complete: sourceComplete, CaptureReason: incompleteReason,
	}
	if structure == nil {
		if capture.CaptureReason == "" {
			capture.CaptureReason = "decoded_structure_unavailable"
		}
		capture.Complete = false
		return aimatch.Analyze(capture)
	}
	if capture.Protocol == "" {
		capture.Protocol = structure.Format
	}
	ordinal := 0
	for _, message := range structure.Messages {
		role := strings.ToLower(strings.TrimSpace(message.Role))
		if message.Content != "" {
			ordinal++
			kind := aimatch.UnitText
			if role == "tool" || role == "function" {
				kind = aimatch.UnitToolResult
			}
			capture.Units = append(capture.Units, aimatch.Unit{
				ID:   fmt.Sprintf("%s:unit-%d", captureID, ordinal),
				Kind: kind, Role: role, Text: message.Content,
				Complete: !message.Truncated,
			})
		}
		if len(message.ToolCallDetails) > 0 {
			for _, call := range message.ToolCallDetails {
				text := strings.TrimSpace(call.Arguments)
				if text == "" {
					continue
				}
				ordinal++
				capture.Units = append(capture.Units, aimatch.Unit{
					ID:   fmt.Sprintf("%s:tool-%d", captureID, ordinal),
					Kind: aimatch.UnitToolArguments, Role: role,
					Text: text, Complete: !message.Truncated,
				})
			}
			continue
		}
		for _, call := range message.ToolCalls {
			if strings.TrimSpace(call) == "" {
				continue
			}
			ordinal++
			capture.Units = append(capture.Units, aimatch.Unit{
				ID:   fmt.Sprintf("%s:tool-%d", captureID, ordinal),
				Kind: aimatch.UnitToolArguments, Role: role,
				Text: call, Complete: !message.Truncated,
			})
		}
	}
	if len(capture.Units) == 0 {
		capture.Complete = false
		capture.CaptureReason = "no_complete_content_units"
	}
	return aimatch.Analyze(capture)
}
