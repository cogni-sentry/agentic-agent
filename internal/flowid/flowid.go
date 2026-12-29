package flowid

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"
)

var fallbackState struct {
	init    sync.Once
	prefix  [8]byte
	counter atomic.Uint64
}

func New() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

// NewFallback returns a process-local unique identifier for hot-path flow
// telemetry. Generating 128 bits of kernel randomness for every local request
// was an unnecessary syscall in the proxy forwarding path. A random prefix
// separates process lifetimes and the atomic suffix separates concurrent
// flows, while the encoded identifier keeps the same 128-bit shape as New.
func NewFallback() string {
	fallbackState.init.Do(func() {
		if _, err := rand.Read(fallbackState.prefix[:]); err != nil {
			// crypto/rand failures are exceptional. A nanosecond seed still
			// separates restarts; the atomic suffix guarantees uniqueness
			// within this process.
			binary.BigEndian.PutUint64(
				fallbackState.prefix[:],
				uint64(time.Now().UnixNano()),
			)
		}
	})
	if binary.BigEndian.Uint64(fallbackState.prefix[:]) == 0 {
		binary.BigEndian.PutUint64(
			fallbackState.prefix[:],
			uint64(time.Now().UnixNano()),
		)
	}
	var raw [16]byte
	copy(raw[:8], fallbackState.prefix[:])
	binary.BigEndian.PutUint64(raw[8:], fallbackState.counter.Add(1))
	return hex.EncodeToString(raw[:])
}
