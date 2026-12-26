package session

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/sunls24/tty-bridge/internal/parser"
)

const maxClosedRetained = 20

type Entry interface {
	Meta() Meta
	Close(reason string)
	Done() <-chan struct{}
}

// Manager coordinates multiple concurrent SSH and SFTP sessions.
type Manager struct {
	mu       sync.RWMutex
	sessions map[string]Entry
	sshSeq   int
	sftpSeq  int
}

func NewManager() *Manager {
	return &Manager{
		sessions: make(map[string]Entry),
	}
}

func (m *Manager) Create(ctx context.Context, spec *parser.TargetSpec) (Meta, error) {
	if spec == nil || spec.Host == "" {
		return Meta{}, fmt.Errorf("invalid target spec")
	}

	m.mu.Lock()
	var id string
	switch spec.Proto {
	case parser.ProtoSFTP:
		m.sftpSeq++
		id = fmt.Sprintf("sftp-%d", m.sftpSeq)
	case parser.ProtoSSH:
		m.sshSeq++
		id = fmt.Sprintf("ssh-%d", m.sshSeq)
	default:
		m.mu.Unlock()
		return Meta{}, fmt.Errorf("unsupported proto %q", spec.Proto)
	}
	m.mu.Unlock()

	var entry Entry
	var err error
	onClose := func(_ string) {
		m.pruneClosed()
	}

	switch spec.Proto {
	case parser.ProtoSSH:
		entry, err = NewSSHSession(ctx, id, spec, onClose)
	case parser.ProtoSFTP:
		entry, err = NewSFTPSession(ctx, id, spec, onClose)
	}
	if err != nil {
		return Meta{}, err
	}

	m.mu.Lock()
	m.sessions[id] = entry
	m.mu.Unlock()

	return entry.Meta(), nil
}

func (m *Manager) List() []Meta {
	m.mu.RLock()
	out := make([]Meta, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s.Meta())
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State == StateAlive
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

func (m *Manager) Get(id string) (Entry, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.sessions[id]
	return e, ok
}

func (m *Manager) GetSSH(id string) (*SSHSession, error) {
	e, ok := m.Get(id)
	if !ok {
		return nil, fmt.Errorf("session %q not found", id)
	}
	s, ok := e.(*SSHSession)
	if !ok {
		return nil, fmt.Errorf("session %q is not an SSH session", id)
	}
	return s, nil
}

func (m *Manager) GetSFTP(id string) (*SFTPSession, error) {
	e, ok := m.Get(id)
	if !ok {
		return nil, fmt.Errorf("session %q not found", id)
	}
	s, ok := e.(*SFTPSession)
	if !ok {
		return nil, fmt.Errorf("session %q is not an SFTP session", id)
	}
	return s, nil
}

func (m *Manager) Close(id string) error {
	m.mu.Lock()
	e, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("session %q not found", id)
	}
	delete(m.sessions, id)
	m.mu.Unlock()

	e.Close("closed by user")
	return nil
}

func (m *Manager) CloseAll() {
	m.mu.RLock()
	all := make([]Entry, 0, len(m.sessions))
	for _, e := range m.sessions {
		all = append(all, e)
	}
	m.mu.RUnlock()

	for _, e := range all {
		e.Close("hub shutting down")
	}
}

func (m *Manager) pruneClosed() {
	m.mu.Lock()
	defer m.mu.Unlock()

	type closedItem struct {
		id   string
		meta Meta
	}
	var closed []closedItem
	for id, e := range m.sessions {
		meta := e.Meta()
		if meta.State == StateClosed {
			closed = append(closed, closedItem{id: id, meta: meta})
		}
	}
	if len(closed) <= maxClosedRetained {
		return
	}
	sort.Slice(closed, func(i, j int) bool {
		ti, tj := closed[i].meta.StartedAt, closed[j].meta.StartedAt
		if closed[i].meta.ClosedAt != nil {
			ti = *closed[i].meta.ClosedAt
		}
		if closed[j].meta.ClosedAt != nil {
			tj = *closed[j].meta.ClosedAt
		}
		return ti.Before(tj)
	})
	for i := 0; i < len(closed)-maxClosedRetained; i++ {
		delete(m.sessions, closed[i].id)
	}
}
