package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sunls24/tty-bridge/internal/ringbuf"
)

const (
	maxCollectBytes  = 4 << 20 // 4 MiB cap for single Exec/ReadWait capture
	scanOverlapBytes = 128
)

// terminalCore implements the transport-agnostic PTY buffer, subscription,
// ReadWait, Exec sentinel capture, resize broadcast, and close lifecycle.
type terminalCore struct {
	id      string
	proto   string
	title   string
	caps    []string
	host    string
	port    int
	user    string
	initDir string
	started time.Time

	rb *ringbuf.Buffer

	writeFn  func([]byte) (int, error)
	resizeFn func(cols, rows int) error
	closeFn  func()

	writeMu  sync.Mutex
	resizeMu sync.Mutex
	execMu   sync.Mutex

	mu          sync.RWMutex
	cols        int
	rows        int
	alive       bool
	closedAt    *time.Time
	closeReason string

	resizeSubs map[chan [2]int]struct{}
	done       chan struct{}
	closeOnce  sync.Once
	onClose    func(id string)
}

func newTerminalCore(id, proto, title string, caps []string, host string, port int, user, initDir string, cols, rows int, onClose func(string)) *terminalCore {
	if cols <= 0 {
		cols = DefaultCols
	}
	if rows <= 0 {
		rows = DefaultRows
	}
	return &terminalCore{
		id:         id,
		proto:      proto,
		title:      title,
		caps:       caps,
		host:       host,
		port:       port,
		user:       user,
		initDir:    initDir,
		started:    time.Now(),
		rb:         ringbuf.New(ringbuf.DefaultCapacity),
		cols:       cols,
		rows:       rows,
		alive:      true,
		resizeSubs: make(map[chan [2]int]struct{}),
		done:       make(chan struct{}),
		onClose:    onClose,
	}
}

func (t *terminalCore) appendOutput(p []byte) {
	if len(p) > 0 {
		_, _ = t.rb.Write(p)
	}
}

func (t *terminalCore) isAlive() bool {
	t.mu.RLock()
	alive := t.alive
	t.mu.RUnlock()
	return alive
}

// markClosed updates offline state and closeReason BEFORE closing the ring buffer so
// any awakened readers/WS handlers immediately observe alive=false and the exact reason.
func (t *terminalCore) markClosed(reason string) {
	t.closeOnce.Do(func() {
		now := time.Now()
		t.mu.Lock()
		t.alive = false
		t.closedAt = &now
		if t.closeReason == "" {
			t.closeReason = reason
		}
		for ch := range t.resizeSubs {
			close(ch)
			delete(t.resizeSubs, ch)
		}
		t.mu.Unlock()

		if t.closeFn != nil {
			t.closeFn()
		}
		t.rb.Close()

		close(t.done)
		if t.onClose != nil {
			t.onClose(t.id)
		}
	})
}

func (t *terminalCore) Close(reason string) {
	if reason == "" {
		reason = "closed by client"
	}
	t.markClosed(reason)
}

func (t *terminalCore) Meta() Meta {
	base, next := t.rb.Offsets()
	t.mu.RLock()
	defer t.mu.RUnlock()
	st := StateAlive
	if !t.alive {
		st = StateClosed
	}
	caps := make([]string, len(t.caps))
	copy(caps, t.caps)
	return Meta{
		ID:           t.id,
		Proto:        t.proto,
		Title:        t.title,
		Capabilities: caps,
		Host:         t.host,
		Port:         t.port,
		User:         t.user,
		InitDir:      t.initDir,
		State:        st,
		StartedAt:    t.started,
		ClosedAt:     t.closedAt,
		CloseReason:  t.closeReason,
		Cols:         t.cols,
		Rows:         t.rows,
		BaseOffset:   base,
		NextOffset:   next,
	}
}

func (t *terminalCore) Write(data []byte) (int, int64, error) {
	if !t.isAlive() {
		return 0, 0, errors.New("session is closed")
	}
	t.writeMu.Lock()
	n, err := t.writeFn(data)
	t.writeMu.Unlock()
	_, next := t.rb.Offsets()
	return n, next, err
}

// Resize invokes the transport resize without holding t.mu across network I/O so
// stalled connections can never deadlock Close() or block Meta() listings.
func (t *terminalCore) Resize(cols, rows int) error {
	if cols < 20 || cols > 500 || rows < 5 || rows > 200 {
		return fmt.Errorf("invalid terminal size %dx%d", cols, rows)
	}
	if !t.isAlive() {
		return errors.New("session is closed")
	}

	t.resizeMu.Lock()
	err := t.resizeFn(cols, rows)
	t.resizeMu.Unlock()
	if err != nil {
		return err
	}

	t.mu.Lock()
	if !t.alive {
		t.mu.Unlock()
		return errors.New("session is closed")
	}
	t.cols = cols
	t.rows = rows
	for ch := range t.resizeSubs {
		select {
		case ch <- [2]int{cols, rows}:
		default:
		}
	}
	t.mu.Unlock()
	return nil
}

func (t *terminalCore) SubscribeResize() (chan [2]int, func()) {
	ch := make(chan [2]int, 8)
	t.mu.Lock()
	if t.alive {
		t.resizeSubs[ch] = struct{}{}
	} else {
		close(ch)
	}
	t.mu.Unlock()
	cancel := func() {
		t.mu.Lock()
		if _, ok := t.resizeSubs[ch]; ok {
			delete(t.resizeSubs, ch)
			close(ch)
		}
		t.mu.Unlock()
	}
	return ch, cancel
}

func (t *terminalCore) Subscribe(tail int) ([]byte, int64, int64, *ringbuf.Subscription) {
	return t.rb.Subscribe(tail)
}

func (t *terminalCore) Read(offset int64, tail int) ReadResult {
	data, base, next, trunc := t.rb.ReadFrom(offset, tail)
	return ReadResult{
		Data:       data,
		BaseOffset: base,
		NextOffset: next,
		Truncated:  trunc,
		Alive:      t.isAlive(),
	}
}

// ReadWait reads output from offset/tail (or only new live chunks when fromLive is true),
// waiting until waitFor matches or output remains quiet for waitQuiet.
func (t *terminalCore) ReadWait(ctx context.Context, offset int64, tail int, fromLive bool, waitQuiet time.Duration, waitFor *regexp.Regexp) ReadResult {
	if waitQuiet <= 0 && waitFor == nil {
		return t.Read(offset, tail)
	}

	var collected []byte
	var base, next int64
	var truncated bool
	var sub *ringbuf.Subscription

	if fromLive {
		base, next, sub = t.rb.SubscribeLive()
	} else {
		collected, base, next, truncated, sub = t.rb.SubscribeFrom(offset, tail)
	}
	defer sub.Close()

	var scanBuf string
	if waitFor != nil && len(collected) > 0 {
		scanBuf = StripANSI(string(collected))
		if waitFor.MatchString(scanBuf) {
			return t.finishRead(collected, base, next, truncated)
		}
		if len(scanBuf) > scanOverlapBytes {
			scanBuf = scanBuf[len(scanBuf)-scanOverlapBytes:]
		}
	}

	var quietTimer *time.Timer
	var quietCh <-chan time.Time
	resetQuiet := func() {
		if waitQuiet <= 0 {
			return
		}
		if quietTimer == nil {
			quietTimer = time.NewTimer(waitQuiet)
			quietCh = quietTimer.C
		} else {
			if !quietTimer.Stop() {
				select {
				case <-quietTimer.C:
				default:
				}
			}
			quietTimer.Reset(waitQuiet)
		}
	}
	if waitQuiet > 0 {
		resetQuiet()
		defer func() {
			if quietTimer != nil {
				quietTimer.Stop()
			}
		}()
	}

	for {
		select {
		case <-ctx.Done():
			return t.finishRead(collected, base, next, truncated)
		case <-quietCh:
			return t.finishRead(collected, base, next, truncated)
		case ev, ok := <-sub.C():
			if !ok {
				if sub.Dropped() {
					truncated = true
				}
				return t.finishRead(collected, base, next, truncated)
			}
			if len(collected)+len(ev.Data) > maxCollectBytes {
				truncated = true
				remain := maxCollectBytes - len(collected)
				if remain > 0 {
					collected = append(collected, ev.Data[:remain]...)
				}
				return t.finishRead(collected, base, next, truncated)
			}
			collected = append(collected, ev.Data...)
			next = ev.NextOffset
			if waitFor != nil {
				scanBuf += StripANSI(string(ev.Data))
				if waitFor.MatchString(scanBuf) {
					return t.finishRead(collected, base, next, truncated)
				}
				if len(scanBuf) > scanOverlapBytes {
					scanBuf = scanBuf[len(scanBuf)-scanOverlapBytes:]
				}
			}
			if waitQuiet > 0 {
				resetQuiet()
			}
		}
	}
}

func (t *terminalCore) finishRead(data []byte, base, next int64, trunc bool) ReadResult {
	return ReadResult{
		Data:       data,
		BaseOffset: base,
		NextOffset: next,
		Truncated:  trunc,
		Alive:      t.isAlive(),
	}
}

// Exec runs a command on a ready POSIX shell using start & end split-literal sentinels so
// real PTY eager echo never leaks sentinel lines into captured output, scanning incrementally in O(N).
func (t *terminalCore) Exec(ctx context.Context, command string, timeout time.Duration) (ExecResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	t.execMu.Lock()
	defer t.execMu.Unlock()

	if !t.isAlive() {
		return ExecResult{}, errors.New("session is closed")
	}

	start := time.Now()
	nonceBytes := make([]byte, 3)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes) // 6 hex chars
	p1, p2 := nonce[:3], nonce[3:]

	_, lastOffset, sub := t.rb.SubscribeLive()
	defer func() { sub.Close() }()

	trimmed := strings.TrimRight(command, "\r\n")
	trimmedTail := strings.TrimRight(trimmed, " \t")
	var cmdLine string
	if strings.ContainsAny(trimmed, "\n#") || strings.HasSuffix(trimmedTail, ";") || strings.HasSuffix(trimmedTail, "&") {
		cmdLine = fmt.Sprintf("{ echo __B%s\"\"%s__;\n%s\necho __E%s\"\"%s:$?__; }\n", p1, p2, trimmed, p1, p2)
	} else {
		cmdLine = fmt.Sprintf("{ echo __B%s\"\"%s__; %s; echo __E%s\"\"%s:$?__; }\n", p1, p2, trimmed, p1, p2)
	}
	if _, _, err := t.Write([]byte(cmdLine)); err != nil {
		return ExecResult{}, err
	}

	beginRe := regexp.MustCompile(`(?m)^__B` + nonce + `__\n`)
	endRe := regexp.MustCompile(`__E` + nonce + `:(-?\d+)__(?:\n|$)`)

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cleanBuf bytes.Buffer
	ansiCarry := ""
	beginDone := false
	scanFrom := 0

	appendClean := func(chunk []byte) (done bool, rc int) {
		sChunk := ansiCarry + string(chunk)
		ansiCarry = ""
		if idx := strings.LastIndexByte(sChunk, '\x1b'); idx != -1 && len(sChunk)-idx < 32 {
			if !ansiPattern.MatchString(sChunk[idx:]) {
				ansiCarry = sChunk[idx:]
				sChunk = sChunk[:idx]
			}
		}
		stripped := normalizeOutput(StripANSI(sChunk))
		if stripped == "" {
			return false, 0
		}

		if cleanBuf.Len()+len(stripped) > maxCollectBytes {
			keep := maxCollectBytes / 2
			cur := cleanBuf.Bytes()
			if len(cur) > keep {
				tailCopy := append([]byte(nil), cur[len(cur)-keep:]...)
				cleanBuf.Reset()
				cleanBuf.Write(tailCopy)
				scanFrom = 0
			}
		}
		prevLen := cleanBuf.Len()
		cleanBuf.WriteString(stripped)

		if !beginDone {
			startIdx := prevLen - scanOverlapBytes
			if startIdx < 0 {
				startIdx = 0
			}
			view := cleanBuf.Bytes()[startIdx:]
			if loc := beginRe.FindIndex(view); loc != nil {
				afterBegin := startIdx + loc[1]
				rest := append([]byte(nil), cleanBuf.Bytes()[afterBegin:]...)
				cleanBuf.Reset()
				cleanBuf.Write(rest)
				beginDone = true
				scanFrom = 0
			}
		}

		if beginDone {
			startIdx := scanFrom - scanOverlapBytes
			if startIdx < 0 {
				startIdx = 0
			}
			view := cleanBuf.Bytes()[startIdx:]
			if loc := endRe.FindSubmatchIndex(view); loc != nil {
				rcStr := string(view[loc[2]:loc[3]])
				code, _ := strconv.Atoi(rcStr)
				endAbs := startIdx + loc[0]
				cleanBuf.Truncate(endAbs)
				return true, code
			}
			scanFrom = cleanBuf.Len()
		}
		return false, 0
	}

	for {
		select {
		case <-execCtx.Done():
			return ExecResult{
				Output:     strings.Trim(cleanBuf.String(), "\n"),
				ExitCode:   -1,
				TimedOut:   true,
				Dirty:      true,
				DurationMs: time.Since(start).Milliseconds(),
			}, nil
		case ev, ok := <-sub.C():
			if !ok {
				if sub.Dropped() {
					sub.Close()
					catchup, _, nextOff, _, newSub := t.rb.SubscribeFrom(lastOffset, 0)
					sub = newSub
					lastOffset = nextOff
					if len(catchup) > 0 {
						if done, code := appendClean(catchup); done {
							return ExecResult{
								Output:     strings.Trim(cleanBuf.String(), "\n"),
								ExitCode:   code,
								TimedOut:   false,
								Dirty:      false,
								DurationMs: time.Since(start).Milliseconds(),
							}, nil
						}
					}
					continue
				}
				return ExecResult{
					Output:     strings.Trim(cleanBuf.String(), "\n"),
					ExitCode:   -1,
					TimedOut:   false,
					Dirty:      true,
					DurationMs: time.Since(start).Milliseconds(),
				}, nil
			}
			lastOffset = ev.NextOffset
			if done, code := appendClean(ev.Data); done {
				return ExecResult{
					Output:     strings.Trim(cleanBuf.String(), "\n"),
					ExitCode:   code,
					TimedOut:   false,
					Dirty:      false,
					DurationMs: time.Since(start).Milliseconds(),
				}, nil
			}
		}
	}
}

func normalizeOutput(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}
