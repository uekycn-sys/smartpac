package outbound

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// NodeInfo describes a configured outbound node for display and API responses.
type NodeInfo struct {
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Address       string `json:"address"`
	Active        bool   `json:"active"`
	LastLatencyMs *int64 `json:"lastLatencyMs"`
	LastError     string `json:"lastError,omitempty"`
}

type managedNode struct {
	name          string
	outbound      Outbound
	lastLatencyMs *int64
	lastError     string
}

// Manager manages multiple Outbound instances and routes DialContext calls to the active one.
type Manager struct {
	mu         sync.RWMutex
	nodes      []*managedNode
	activeName string
	onChange   func(activeName string, uris []string)
}

// NewManager creates an outbound Manager from a list of node URIs and an optional active node name.
func NewManager(uris []string, activeName string) (*Manager, error) {
	m := &Manager{}
	for _, raw := range uris {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if _, err := m.AddURI(raw); err != nil {
			_ = m.Close()
			return nil, err
		}
	}
	if activeName != "" {
		if err := m.Select(activeName); err != nil {
			// Fall back to first node if requested active node is absent
			m.mu.Lock()
			if len(m.nodes) > 0 {
				m.activeName = m.nodes[0].name
			}
			m.mu.Unlock()
		}
	}
	return m, nil
}

// SetOnChange sets an optional callback invoked when nodes or active selection change.
func (m *Manager) SetOnChange(fn func(activeName string, uris []string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = fn
}

func (m *Manager) notifyChangeLocked() {
	if m.onChange == nil {
		return
	}
	uris := make([]string, len(m.nodes))
	for i, n := range m.nodes {
		uris[i] = n.outbound.RawURI()
	}
	cb := m.onChange
	active := m.activeName
	go cb(active, uris)
}

func (m *Manager) uniqueNameLocked(base, protocol, addr string) string {
	candidate := strings.TrimSpace(base)
	if candidate == "" {
		candidate = fmt.Sprintf("%s-%s", protocol, addr)
	}
	exists := func(name string) bool {
		for _, n := range m.nodes {
			if n.name == name {
				return true
			}
		}
		return false
	}
	if !exists(candidate) {
		return candidate
	}
	for i := 2; ; i++ {
		next := fmt.Sprintf("%s-%d", candidate, i)
		if !exists(next) {
			return next
		}
	}
}

// AddURI parses rawURI, constructs the outbound, and adds it to the manager.
func (m *Manager) AddURI(rawURI string) (NodeInfo, error) {
	ob, err := ParseAndCreate(rawURI)
	if err != nil {
		return NodeInfo{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	name := m.uniqueNameLocked(ob.Name(), ob.Protocol(), ob.Address())
	node := &managedNode{
		name:     name,
		outbound: ob,
	}
	m.nodes = append(m.nodes, node)
	if m.activeName == "" {
		m.activeName = name
	}
	info := m.toInfoLocked(node)
	m.notifyChangeLocked()
	return info, nil
}

// Remove removes an outbound node by name and closes it.
func (m *Manager) Remove(name string) error {
	m.mu.Lock()
	idx := -1
	for i, n := range m.nodes {
		if n.name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		m.mu.Unlock()
		return fmt.Errorf("outbound node %q not found", name)
	}
	removed := m.nodes[idx]
	m.nodes = append(m.nodes[:idx], m.nodes[idx+1:]...)
	if m.activeName == name {
		if len(m.nodes) > 0 {
			m.activeName = m.nodes[0].name
		} else {
			m.activeName = ""
		}
	}
	m.notifyChangeLocked()
	m.mu.Unlock()

	return removed.outbound.Close()
}

// Select switches the active outbound node by name.
func (m *Manager) Select(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nodes {
		if n.name == name {
			m.activeName = name
			m.notifyChangeLocked()
			return nil
		}
	}
	return fmt.Errorf("outbound node %q not found", name)
}

// Active returns the currently active Outbound, or nil if none is configured.
func (m *Manager) Active() Outbound {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.nodes {
		if n.name == m.activeName {
			return n.outbound
		}
	}
	if len(m.nodes) > 0 {
		return m.nodes[0].outbound
	}
	return nil
}

// ActiveInfo returns NodeInfo for the active outbound, if any.
func (m *Manager) ActiveInfo() (NodeInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.nodes {
		if n.name == m.activeName {
			return m.toInfoLocked(n), true
		}
	}
	return NodeInfo{}, false
}

// List returns metadata for all configured outbounds.
func (m *Manager) List() []NodeInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]NodeInfo, len(m.nodes))
	for i, n := range m.nodes {
		res[i] = m.toInfoLocked(n)
	}
	return res
}

func (m *Manager) toInfoLocked(n *managedNode) NodeInfo {
	return NodeInfo{
		Name:          n.name,
		Protocol:      n.outbound.Protocol(),
		Address:       n.outbound.Address(),
		Active:        n.name == m.activeName,
		LastLatencyMs: n.lastLatencyMs,
		LastError:     n.lastError,
	}
}

// DialContext dials target address through the currently active outbound.
func (m *Manager) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ob := m.Active()
	if ob == nil {
		return nil, fmt.Errorf("no outbound proxy node configured")
	}
	return ob.DialContext(ctx, network, address)
}

// TestLatency dials a target address (e.g. "www.gstatic.com:80" or "cp.cloudflare.com:80") via the named node.
func (m *Manager) TestLatency(ctx context.Context, name, targetAddr string) (int64, error) {
	m.mu.RLock()
	var targetNode *managedNode
	for _, n := range m.nodes {
		if n.name == name {
			targetNode = n
			break
		}
	}
	m.mu.RUnlock()
	if targetNode == nil {
		return 0, fmt.Errorf("outbound node %q not found", name)
	}

	if targetAddr == "" {
		targetAddr = "cp.cloudflare.com:80"
	}
	start := time.Now()
	conn, err := targetNode.outbound.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		m.mu.Lock()
		targetNode.lastError = err.Error()
		m.mu.Unlock()
		return 0, err
	}
	// Send minimal HTTP request to verify end-to-end tunnel stream actually flows.
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, writeErr := conn.Write([]byte("HEAD / HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n"))
	if writeErr == nil {
		buf := make([]byte, 16)
		_, readErr := conn.Read(buf)
		if readErr != nil {
			writeErr = readErr
		}
	}
	_ = conn.Close()

	if writeErr != nil {
		m.mu.Lock()
		targetNode.lastError = writeErr.Error()
		m.mu.Unlock()
		return 0, writeErr
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	m.mu.Lock()
	targetNode.lastLatencyMs = &ms
	targetNode.lastError = ""
	m.mu.Unlock()
	return ms, nil
}

// Close closes all managed outbounds.
func (m *Manager) Close() error {
	m.mu.Lock()
	nodes := m.nodes
	m.nodes = nil
	m.activeName = ""
	m.mu.Unlock()

	var firstErr error
	for _, n := range nodes {
		if err := n.outbound.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
