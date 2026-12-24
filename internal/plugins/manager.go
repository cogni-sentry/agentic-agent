package plugins

import (
	"errors"
	"fmt"
	"sort"
	"sync"
)

var ErrUnknownPlugin = errors.New("unknown plugin")

type Snapshot struct {
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Running   bool   `json:"running"`
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
	Details   any    `json:"details,omitempty"`
}

type Controller interface {
	Snapshot() Snapshot
	SetEnabled(bool) error
}

type Manager struct {
	mu      sync.RWMutex
	plugins map[string]Controller
	aliases map[string]string
}

func NewManager() *Manager {
	return &Manager{
		plugins: make(map[string]Controller),
		aliases: make(map[string]string),
	}
}

func (m *Manager) Register(name string, controller Controller) {
	if m == nil || controller == nil {
		return
	}
	m.mu.Lock()
	m.plugins[name] = controller
	m.mu.Unlock()
}

// RegisterAlias keeps legacy control names compatible without listing the same
// plugin twice in snapshots. The target must already be registered.
func (m *Manager) RegisterAlias(alias, target string) {
	if m == nil || alias == "" || target == "" || alias == target {
		return
	}
	m.mu.Lock()
	if _, exists := m.plugins[target]; exists {
		m.aliases[alias] = target
	}
	m.mu.Unlock()
}

func (m *Manager) Snapshots() []Snapshot {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	names := make([]string, 0, len(m.plugins))
	controllers := make(map[string]Controller, len(m.plugins))
	for name, controller := range m.plugins {
		names = append(names, name)
		controllers[name] = controller
	}
	m.mu.RUnlock()
	sort.Strings(names)
	result := make([]Snapshot, 0, len(names))
	for _, name := range names {
		snapshot := controllers[name].Snapshot()
		if snapshot.Name == "" {
			snapshot.Name = name
		}
		result = append(result, snapshot)
	}
	return result
}

func (m *Manager) SetEnabled(name string, enabled bool) error {
	if m == nil {
		return errors.New("plugin manager is unavailable")
	}
	m.mu.RLock()
	controller := m.plugins[name]
	if controller == nil {
		if target := m.aliases[name]; target != "" {
			controller = m.plugins[target]
		}
	}
	m.mu.RUnlock()
	if controller == nil {
		return fmt.Errorf("%w: %s", ErrUnknownPlugin, name)
	}
	return controller.SetEnabled(enabled)
}
