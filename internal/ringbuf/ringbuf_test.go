package ringbuf

import (
	"bytes"
	"testing"
)

func TestRingBufferWrapAndTruncated(t *testing.T) {
	rb := New(10)
	_, _ = rb.Write([]byte("012345"))
	data, base, next, trunc := rb.ReadFrom(0, 0)
	if string(data) != "012345" || base != 0 || next != 6 || trunc {
		t.Fatalf("unexpected initial read: %q base=%d next=%d trunc=%v", data, base, next, trunc)
	}

	_, _ = rb.Write([]byte("6789abcd"))
	data, base, next, trunc = rb.ReadFrom(2, 0)
	if !trunc || base != 4 || next != 14 || string(data) != "456789abcd" {
		t.Fatalf("unexpected wrapped read: %q base=%d next=%d trunc=%v", data, base, next, trunc)
	}

	data, _, _, trunc = rb.ReadFrom(10, 0)
	if trunc || string(data) != "abcd" {
		t.Fatalf("unexpected offset read: %q trunc=%v", data, trunc)
	}

	data, _, _, _ = rb.ReadFrom(0, 3)
	if string(data) != "bcd" {
		t.Fatalf("unexpected tail read: %q", data)
	}
}

func TestSubscribeAtomicSnapshotAndSlowDrop(t *testing.T) {
	rb := New(64)
	_, _ = rb.Write([]byte("hello "))
	snap, _, next, sub := rb.Subscribe(0)
	defer sub.Close()
	if string(snap) != "hello " || next != 6 {
		t.Fatalf("unexpected snapshot: %q next=%d", snap, next)
	}

	_, _ = rb.Write([]byte("world"))
	ev := <-sub.C()
	if string(ev.Data) != "world" || ev.NextOffset != 11 {
		t.Fatalf("unexpected event: %+v", ev)
	}

	// Slow consumer must be disconnected and marked Dropped()=true rather than blocking Write.
	_, _, _, slow := rb.Subscribe(0)
	for i := 0; i < subQueueDepth+10; i++ {
		_, _ = rb.Write([]byte("x"))
	}
	var drained int
	for range slow.C() {
		drained++
	}
	if drained != subQueueDepth || !slow.Dropped() {
		t.Fatalf("expected slow consumer dropped after %d items, got drained=%d dropped=%v", subQueueDepth, drained, slow.Dropped())
	}

	// SubscribeLive does not copy history.
	_, nextLive, liveSub := rb.SubscribeLive()
	defer liveSub.Close()
	_, _ = rb.Write([]byte("Z"))
	liveEv := <-liveSub.C()
	if string(liveEv.Data) != "Z" || liveEv.NextOffset != nextLive+1 {
		t.Fatalf("unexpected live event: %+v", liveEv)
	}

	big := bytes.Repeat([]byte("A"), 100)
	_, _ = rb.Write(big)
	data, _, _, _ := rb.ReadFrom(0, 64)
	if len(data) != 64 || !bytes.Equal(data, bytes.Repeat([]byte("A"), 64)) {
		t.Fatalf("unexpected oversized write result len=%d", len(data))
	}
}
