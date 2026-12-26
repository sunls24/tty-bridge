package ringbuf

import (
	"sync"
	"sync/atomic"
)

const (
	DefaultCapacity = 2 << 20 // 2 MiB
	subQueueDepth   = 128
)

// Event represents a contiguous chunk appended to the ring buffer.
type Event struct {
	Data       []byte
	NextOffset int64
}

// Subscription receives live byte chunks without backpressuring writers.
type Subscription struct {
	ch      chan Event
	once    sync.Once
	rb      *Buffer
	dropped atomic.Bool
}

func (s *Subscription) C() <-chan Event { return s.ch }

// Dropped reports whether this subscription was closed due to slow consumption
// rather than buffer/session closure.
func (s *Subscription) Dropped() bool { return s.dropped.Load() }

func (s *Subscription) Close() {
	s.once.Do(func() {
		s.rb.unsubscribe(s)
	})
}

// Buffer is a fixed-capacity ring buffer with monotonic byte offsets and non-blocking pub/sub.
type Buffer struct {
	mu           sync.Mutex
	buf          []byte
	head         int
	size         int
	totalWritten int64
	subs         map[*Subscription]struct{}
	closed       bool
}

func New(capacity int) *Buffer {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Buffer{
		buf:  make([]byte, capacity),
		subs: make(map[*Subscription]struct{}),
	}
}

func (b *Buffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	b.mu.Lock()
	capN := len(b.buf)
	data := p
	if len(data) >= capN {
		copy(b.buf, data[len(data)-capN:])
		b.head = 0
		b.size = capN
	} else {
		writePos := (b.head + b.size) % capN
		first := capN - writePos
		if first >= len(data) {
			copy(b.buf[writePos:], data)
		} else {
			copy(b.buf[writePos:], data[:first])
			copy(b.buf[0:], data[first:])
		}
		if b.size+len(data) > capN {
			overflow := b.size + len(data) - capN
			b.head = (b.head + overflow) % capN
			b.size = capN
		} else {
			b.size += len(data)
		}
	}
	b.totalWritten += int64(len(p))
	nextOff := b.totalWritten

	if len(b.subs) > 0 {
		chunk := make([]byte, len(p))
		copy(chunk, p)
		ev := Event{Data: chunk, NextOffset: nextOff}
		for sub := range b.subs {
			select {
			case sub.ch <- ev:
			default:
				// Slow consumer: drop and close channel so PTY is never backpressured.
				sub.dropped.Store(true)
				delete(b.subs, sub)
				close(sub.ch)
			}
		}
	}
	b.mu.Unlock()
	return len(p), nil
}

// Close closes all active subscriber channels (buffer remains readable for post-mortem inspection).
func (b *Buffer) Close() {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		for sub := range b.subs {
			delete(b.subs, sub)
			close(sub.ch)
		}
	}
	b.mu.Unlock()
}

func (b *Buffer) Offsets() (baseOffset, nextOffset int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalWritten - int64(b.size), b.totalWritten
}

// ReadFrom returns bytes starting at offset (or the last `tail` bytes when tail > 0).
func (b *Buffer) ReadFrom(offset int64, tail int) (data []byte, baseOffset, nextOffset int64, truncated bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.readFromLocked(offset, tail)
}

// SubscribeLive registers for subsequent live chunks without copying historical data.
func (b *Buffer) SubscribeLive() (baseOffset, nextOffset int64, sub *Subscription) {
	b.mu.Lock()
	defer b.mu.Unlock()
	baseOffset = b.totalWritten - int64(b.size)
	nextOffset = b.totalWritten
	sub = b.newSubLocked()
	return baseOffset, nextOffset, sub
}

// SubscribeFrom atomically snapshots bytes from offset (or last `tail` bytes when tail > 0)
// and registers for subsequent live chunks with no gap or duplication.
func (b *Buffer) SubscribeFrom(offset int64, tail int) (snapshot []byte, baseOffset, nextOffset int64, truncated bool, sub *Subscription) {
	b.mu.Lock()
	defer b.mu.Unlock()
	snapshot, baseOffset, nextOffset, truncated = b.readFromLocked(offset, tail)
	sub = b.newSubLocked()
	return snapshot, baseOffset, nextOffset, truncated, sub
}

// Subscribe atomically snapshots existing history (last `tail` bytes, or all if tail <= 0)
// and registers for subsequent live chunks.
func (b *Buffer) Subscribe(tail int) (snapshot []byte, baseOffset, nextOffset int64, sub *Subscription) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if tail > 0 {
		snapshot, baseOffset, nextOffset, _ = b.readFromLocked(0, tail)
	} else {
		snapshot, baseOffset, nextOffset, _ = b.readFromLocked(b.totalWritten-int64(b.size), 0)
	}
	sub = b.newSubLocked()
	return snapshot, baseOffset, nextOffset, sub
}

func (b *Buffer) newSubLocked() *Subscription {
	sub := &Subscription{
		ch: make(chan Event, subQueueDepth),
		rb: b,
	}
	if b.closed {
		close(sub.ch)
	} else {
		b.subs[sub] = struct{}{}
	}
	return sub
}

func (b *Buffer) unsubscribe(sub *Subscription) {
	b.mu.Lock()
	if _, ok := b.subs[sub]; ok {
		delete(b.subs, sub)
		close(sub.ch)
	}
	b.mu.Unlock()
}

func (b *Buffer) readFromLocked(offset int64, tail int) (data []byte, baseOffset, nextOffset int64, truncated bool) {
	baseOffset = b.totalWritten - int64(b.size)
	nextOffset = b.totalWritten
	if b.size == 0 {
		return nil, baseOffset, nextOffset, offset > 0 && offset < baseOffset
	}

	var startRel int
	if tail > 0 {
		if tail < b.size {
			startRel = b.size - tail
		}
	} else {
		if offset < baseOffset {
			truncated = true
			startRel = 0
		} else if offset >= nextOffset {
			return nil, baseOffset, nextOffset, false
		} else {
			startRel = int(offset - baseOffset)
		}
	}

	count := b.size - startRel
	if count <= 0 {
		return nil, baseOffset, nextOffset, truncated
	}
	out := make([]byte, count)
	capN := len(b.buf)
	pos := (b.head + startRel) % capN
	first := capN - pos
	if first >= count {
		copy(out, b.buf[pos:pos+count])
	} else {
		copy(out, b.buf[pos:])
		copy(out[first:], b.buf[:count-first])
	}
	return out, baseOffset, nextOffset, truncated
}
