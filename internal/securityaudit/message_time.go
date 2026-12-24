package securityaudit

import "time"

// ExchangeMessagePairTime returns the observation time of one complete
// business model API exchange. A message pair is a captured request and its
// corresponding response, not a user/assistant role sequence. Agent runtimes
// routinely issue continuation calls whose request contains only a tool result
// and whose response contains only reasoning or another tool call; those
// exchanges are still complete and must advance the pair timestamp.
func ExchangeMessagePairTime(
	requestObserved bool,
	responseObserved bool,
	observedAt time.Time,
	messages ...Message,
) (time.Time, bool) {
	if !requestObserved || !responseObserved {
		return time.Time{}, false
	}
	latest := observedAt.UTC()
	for _, message := range messages {
		if itemTime := message.ObservedAt.UTC(); !itemTime.IsZero() && itemTime.After(latest) {
			latest = itemTime
		}
	}
	if latest.IsZero() {
		return time.Time{}, false
	}
	return latest, true
}
