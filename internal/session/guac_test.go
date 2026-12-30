package session

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestGuacParserSplitMultiByteUTF8(t *testing.T) {
	wire := string(encodeGuac("blob", "1", "中文测试🔥OK")) + string(encodeGuac("end", "1"))
	var p guacParser
	var got [][]string
	// Feed 1 byte at a time so every multi-byte UTF-8 rune splits across frame boundaries.
	for i := 0; i < len(wire); i++ {
		insts, err := p.feed(wire[i : i+1])
		if err != nil {
			t.Fatalf("feed at byte %d failed: %v", i, err)
		}
		got = append(got, insts...)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 instructions, got %d: %#v", len(got), got)
	}
	if got[0][0] != "blob" || got[0][1] != "1" || got[0][2] != "中文测试🔥OK" {
		t.Fatalf("unexpected first instruction: %#v", got[0])
	}
	if got[1][0] != "end" || got[1][1] != "1" {
		t.Fatalf("unexpected second instruction: %#v", got[1])
	}
}

func TestGuacDownloadNormalAbortAndOverflow(t *testing.T) {
	// 1. Normal EOF drains buffered chunks before io.EOF.
	dl := newGuacDownload("1")
	if !dl.push([]byte("part1")) || !dl.push([]byte("part2")) {
		t.Fatal("push failed unexpectedly")
	}
	dl.finish(nil)
	c1, err := dl.next()
	if err != nil || string(c1) != "part1" {
		t.Fatalf("chunk1=(%q,%v)", c1, err)
	}
	c2, err := dl.next()
	if err != nil || string(c2) != "part2" {
		t.Fatalf("chunk2=(%q,%v)", c2, err)
	}
	if _, err := dl.next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}

	// 2. Abnormal close returns non-EOF error (never silently truncates).
	dlAbort := newGuacDownload("2")
	_ = dlAbort.push([]byte("partial"))
	dlAbort.finish(errors.New("websocket dropped"))
	if _, err := dlAbort.next(); err == nil || errors.Is(err, io.EOF) || !strings.Contains(err.Error(), "websocket dropped") {
		t.Fatalf("expected abort error, got %v", err)
	}

	// 3. Overflow rejects without blocking and surfaces error to reader.
	dlFull := newGuacDownload("3")
	for i := 0; i < guacDownloadMaxChunks; i++ {
		if !dlFull.push([]byte("x")) {
			t.Fatalf("unexpected push failure at %d", i)
		}
	}
	if dlFull.push([]byte("overflow")) {
		t.Fatal("expected overflow push to return false")
	}
	if _, err := dlFull.next(); err == nil || !strings.Contains(err.Error(), "overflow") {
		t.Fatalf("expected overflow error, got %v", err)
	}
}

func TestGuacUploadStreamSlotIsolation(t *testing.T) {
	g := &GuacSession{nextUploadSlot: 1}
	s1, idx1, err := g.allocUploadStream()
	if err != nil || s1 != 1 || idx1 != "1" {
		t.Fatalf("first upload slot=(%d,%q,%v), want (1,\"1\",nil)", s1, idx1, err)
	}
	g.freeUploadStream(s1)

	// Immediate reallocation must advance round-robin instead of reusing slot 1 (or slot 0).
	s2, idx2, err := g.allocUploadStream()
	if err != nil || s2 != 2 || idx2 != "2" {
		t.Fatalf("second upload slot=(%d,%q,%v), want (2,\"2\",nil)", s2, idx2, err)
	}
	g.freeUploadStream(s2)

	for i := 0; i < guacMaxClientStreams*2; i++ {
		s, _, err := g.allocUploadStream()
		if err != nil {
			t.Fatalf("alloc %d failed: %v", i, err)
		}
		if s == 0 || s >= guacMaxClientStreams {
			t.Fatalf("invalid upload slot %d (must be 1..%d)", s, guacMaxClientStreams-1)
		}
		g.freeUploadStream(s)
	}
}

func TestParseGuacTargetMergesQueryAndFragment(t *testing.T) {
	wsURL, host, port, title, err := ParseGuacTarget("https://bastion.example.com:28443/guacamole/?lang=zh#/client?token=tok123&title=node-1")
	if err != nil {
		t.Fatalf("ParseGuacTarget failed: %v", err)
	}
	if host != "bastion.example.com" || port != 28443 || title != "node-1" {
		t.Fatalf("got host=%q port=%d title=%q", host, port, title)
	}
	u, err := url.Parse(wsURL)
	if err != nil {
		t.Fatalf("parse wsURL: %v", err)
	}
	q := u.Query()
	if q.Get("lang") != "zh" || q.Get("token") != "tok123" || q.Get("mode") != "client" {
		t.Fatalf("unexpected merged query: %v", q)
	}
}

func TestGuacUploadCancelSendsEndAndAckCloseRace(t *testing.T) {
	endSeen := make(chan string, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var p guacParser
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			insts, err := p.feed(string(data))
			if err != nil {
				return
			}
			for _, inst := range insts {
				if len(inst) >= 2 && inst[0] == "end" {
					select {
					case endSeen <- inst[1]:
					default:
					}
				}
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial mock ws: %v", err)
	}

	core := newTerminalCore("g1", "guac", "", []string{CapTerminal, CapFile}, "127.0.0.1", 80, "", "/", DefaultCols, DefaultRows, nil)
	g := &GuacSession{
		terminalCore:    core,
		conn:            conn,
		stopCh:          make(chan struct{}),
		firstSyncCh:     make(chan struct{}),
		pipeReadyCh:     make(chan struct{}),
		nextUploadSlot:  1,
		fsObjIdx:        "0",
		hasFS:           true,
		pendingGets:     make(map[string][]chan guacBodyEvent),
		activeDownloads: make(map[string]*guacDownload),
		activeAcks:      make(map[string]chan guacAck),
	}
	core.closeFn = g.closeTransport

	// 1. Upload cancellation while awaiting put ack must send end to release remote handle.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := g.Upload(ctx, "/tmp/a.txt", strings.NewReader("abc")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	select {
	case idx := <-endSeen:
		if idx != "1" {
			t.Fatalf("expected end for stream 1, got %q", idx)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for end instruction on canceled upload")
	}

	// 2. Concurrent ack handling and session close must not panic or race.
	ackCh := make(chan guacAck, 1)
	g.stateMu.Lock()
	g.activeAcks["2"] = ackCh
	g.stateMu.Unlock()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		g.handleInstruction([]string{"ack", "2", "OK", "0"})
	}()
	go func() {
		defer wg.Done()
		g.Close("test close")
	}()
	wg.Wait()
}
