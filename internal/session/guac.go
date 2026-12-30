package session

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"github.com/sunls24/tty-bridge/internal/parser"
)

const (
	guacKeepAliveInterval = 5 * time.Second
	guacWriteTimeout      = 10 * time.Second
	guacUploadAckTimeout  = 30 * time.Second
	guacChunkSize         = 6048 // libguac GUAC_PROTOCOL_BLOB_MAX_LENGTH
	guacMaxClientStreams  = 64   // libguac GUAC_USER_MAX_STREAMS (0 reserved for STDIN, 1..63 for Upload)
	guacDownloadMaxChunks = 64
	guacCharWidthPx       = 8
	guacCharHeightPx      = 21
	guacIndexMimeSuffix   = ".stream-index+json"
)

type guacBodyEvent struct {
	streamIdx string
	mime      string
	name      string
	dl        *guacDownload
}

type guacAck struct {
	code    int
	message string
}

type guacDownload struct {
	streamIdx string
	mu        sync.Mutex
	cond      *sync.Cond
	chunks    [][]byte
	eof       bool
	err       error
}

func newGuacDownload(streamIdx string) *guacDownload {
	d := &guacDownload{streamIdx: streamIdx}
	d.cond = sync.NewCond(&d.mu)
	return d
}

// push queues a blob chunk without blocking readLoop; returns false on overflow or finished stream.
func (d *guacDownload) push(data []byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.eof || d.err != nil {
		return false
	}
	if len(d.chunks) >= guacDownloadMaxChunks {
		d.err = errors.New("guacamole download buffer overflow")
		d.cond.Broadcast()
		return false
	}
	d.chunks = append(d.chunks, data)
	d.cond.Signal()
	return true
}

// finish terminates the stream with nil (normal EOF) or an error (abnormal abort).
// Returns true if this call transitioned the stream from active to finished.
func (d *guacDownload) finish(err error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.eof || d.err != nil {
		return false
	}
	if err != nil {
		d.err = err
	} else {
		d.eof = true
	}
	d.cond.Broadcast()
	return true
}

func (d *guacDownload) next() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.chunks) == 0 && !d.eof && d.err == nil {
		d.cond.Wait()
	}
	if d.err != nil {
		return nil, d.err
	}
	if len(d.chunks) > 0 {
		chunk := d.chunks[0]
		d.chunks[0] = nil
		d.chunks = d.chunks[1:]
		return chunk, nil
	}
	return nil, io.EOF
}

// GuacSession bridges an Apache Guacamole SSH WebSocket session as both
// a TerminalSession (via STDIN/STDOUT pipes) and a FileSession (via filesystem).
type GuacSession struct {
	*terminalCore

	conn      *websocket.Conn
	wsWriteMu sync.Mutex

	stopCh       chan struct{}
	firstSyncCh  chan struct{}
	firstSyncOne sync.Once
	pipeReadyCh  chan struct{}
	pipeReadyOne sync.Once

	stateMu         sync.Mutex
	inUseStreams    [guacMaxClientStreams]bool
	nextUploadSlot  int
	stdoutStreamIdx string
	fsObjIdx        string
	hasFS           bool
	pendingGets     map[string][]chan guacBodyEvent
	activeDownloads map[string]*guacDownload
	activeAcks      map[string]chan guacAck
}

// ParseGuacTarget normalizes a Guacamole SPA URL (e.g. https://host/guacamole/#/client?token=...)
// or direct websocket-tunnel URL into a dialable wss:// URL plus display metadata.
func ParseGuacTarget(rawURL string) (wsURL, host string, port int, title string, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", 0, "", fmt.Errorf("invalid guacamole url: %w", err)
	}
	if u.Host == "" {
		return "", "", 0, "", errors.New("guacamole url missing host")
	}

	wsScheme := "wss"
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		wsScheme = "ws"
	case "https", "wss":
		wsScheme = "wss"
	default:
		return "", "", 0, "", fmt.Errorf("unsupported guacamole url scheme %q", u.Scheme)
	}

	host = u.Hostname()
	port = 443
	if wsScheme == "ws" {
		port = 80
	}
	if pStr := u.Port(); pStr != "" {
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p <= 0 || p > 65535 {
			return "", "", 0, "", fmt.Errorf("invalid port %q", pStr)
		}
		port = p
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", "", 0, "", fmt.Errorf("invalid guacamole query: %w", err)
	}
	if _, fragQuery, ok := strings.Cut(u.Fragment, "?"); ok {
		fq, err := url.ParseQuery(fragQuery)
		if err != nil {
			return "", "", 0, "", fmt.Errorf("invalid guacamole query: %w", err)
		}
		for k, vs := range fq {
			q[k] = vs
		}
	}
	title = strings.TrimSpace(q.Get("title"))
	if q.Get("mode") == "" {
		q.Set("mode", "client")
	}
	if q.Get("GUAC_WIDTH") == "" {
		q.Set("GUAC_WIDTH", strconv.Itoa(DefaultCols*guacCharWidthPx))
	}
	if q.Get("GUAC_HEIGHT") == "" {
		q.Set("GUAC_HEIGHT", strconv.Itoa(DefaultRows*guacCharHeightPx))
	}
	if q.Get("GUAC_DPI") == "" {
		q.Set("GUAC_DPI", "96")
	}

	wsPath := u.Path
	if !strings.HasSuffix(wsPath, "/websocket-tunnel") {
		if wsPath == "" || wsPath == "/" {
			wsPath = "/guacamole/websocket-tunnel"
		} else {
			wsPath = strings.TrimRight(wsPath, "/") + "/websocket-tunnel"
		}
	}

	target := url.URL{
		Scheme:   wsScheme,
		Host:     u.Host,
		Path:     wsPath,
		RawQuery: q.Encode(),
	}
	return target.String(), host, port, title, nil
}

func NewGuacSession(ctx context.Context, id string, spec *parser.TargetSpec, onClose func(id string)) (*GuacSession, error) {
	wsURL, host, port, parsedTitle, err := ParseGuacTarget(spec.URL)
	if err != nil {
		return nil, err
	}
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		title = parsedTitle
	}
	if title == "" {
		title = fmt.Sprintf("%s:%d", host, port)
	}

	hdr := http.Header{}
	if spec.Cookie != "" {
		hdr.Set("Cookie", spec.Cookie)
	}
	if u, err := url.Parse(spec.URL); err == nil && u.Host != "" {
		originScheme := "https"
		if s := strings.ToLower(u.Scheme); s == "http" || s == "ws" {
			originScheme = "http"
		}
		hdr.Set("Origin", originScheme+"://"+u.Host)
	}

	dialer := &websocket.Dialer{
		HandshakeTimeout: dialTimeout,
		Subprotocols:     []string{"guacamole"},
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialTCP(dctx, addr, spec.DialProxy, spec.ProxyToken)
		},
	}

	conn, resp, err := dialer.DialContext(ctx, wsURL, hdr)
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			return nil, fmt.Errorf("guacamole dial %s (http %d): %w %s", host, resp.StatusCode, err, strings.TrimSpace(string(body)))
		}
		return nil, fmt.Errorf("guacamole dial %s: %w", host, err)
	}

	core := newTerminalCore(id, parser.ProtoGuac, title, []string{CapTerminal, CapFile}, host, port, spec.User, "/", DefaultCols, DefaultRows, onClose)
	g := &GuacSession{
		terminalCore:    core,
		conn:            conn,
		stopCh:          make(chan struct{}),
		firstSyncCh:     make(chan struct{}),
		pipeReadyCh:     make(chan struct{}),
		nextUploadSlot:  1,
		pendingGets:     make(map[string][]chan guacBodyEvent),
		activeDownloads: make(map[string]*guacDownload),
		activeAcks:      make(map[string]chan guacAck),
	}

	core.writeFn = g.writeStdinPipe
	core.resizeFn = g.sendResize
	core.closeFn = g.closeTransport

	go g.readLoop()
	go g.keepAliveLoop()

	if err := g.activateStdoutPipe(ctx); err != nil {
		g.Close("init failed: " + err.Error())
		return nil, err
	}

	return g, nil
}

func (g *GuacSession) activateStdoutPipe(ctx context.Context) error {
	closedErr := func(prefix string) error {
		if reason := g.Meta().CloseReason; reason != "" {
			return fmt.Errorf("%s: %s", prefix, reason)
		}
		return errors.New(prefix)
	}

	// Wait for the first sync frame (or up to 2s) so guacd finishes session bootstrap.
	syncWait := time.NewTimer(2 * time.Second)
	select {
	case <-g.firstSyncCh:
		syncWait.Stop()
	case <-g.done:
		syncWait.Stop()
		return closedErr("guacamole session closed during startup")
	case <-ctx.Done():
		syncWait.Stop()
		return ctx.Err()
	case <-syncWait.C:
	}

	// Small settle delay so remote shell prompt is ready before sending OSC 482202.
	select {
	case <-time.After(200 * time.Millisecond):
	case <-ctx.Done():
		return ctx.Err()
	case <-g.done:
		return closedErr("guacamole session closed during startup")
	}

	// Flag 2 = GUAC_TERMINAL_PIPE_AUTOFLUSH so guacd flushes STDOUT on every frame instead of buffering until full.
	activateCmd := []byte(" printf '\\033]482202;2;STDOUT\\007'\n")
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()

	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if _, err := g.writeStdinPipe(activateCmd); err != nil {
			return fmt.Errorf("send stdout pipe activation: %w", err)
		}
		var retryC <-chan time.Time
		var retry *time.Timer
		if attempt < maxAttempts-1 {
			retry = time.NewTimer(1500 * time.Millisecond)
			retryC = retry.C
		}
		select {
		case <-g.pipeReadyCh:
			if retry != nil {
				retry.Stop()
			}
			return nil
		case <-g.done:
			if retry != nil {
				retry.Stop()
			}
			return closedErr("guacamole session closed before STDOUT pipe opened")
		case <-ctx.Done():
			if retry != nil {
				retry.Stop()
			}
			return ctx.Err()
		case <-deadline.C:
			if retry != nil {
				retry.Stop()
			}
			return errors.New("timed out waiting for guacamole STDOUT pipe (OSC 482202 not acknowledged)")
		case <-retryC:
		}
	}
	return errors.New("timed out waiting for guacamole STDOUT pipe (OSC 482202 not acknowledged)")
}

func (g *GuacSession) closeTransport() {
	select {
	case <-g.stopCh:
	default:
		close(g.stopCh)
	}
	_ = g.conn.Close()

	closeErr := errors.New("guacamole session closed")
	if reason := g.Meta().CloseReason; reason != "" {
		closeErr = fmt.Errorf("guacamole session closed: %s", reason)
	}

	g.stateMu.Lock()
	for k, waiters := range g.pendingGets {
		for _, ch := range waiters {
			close(ch)
		}
		delete(g.pendingGets, k)
	}
	for k, dl := range g.activeDownloads {
		dl.finish(closeErr)
		delete(g.activeDownloads, k)
	}
	for k, ch := range g.activeAcks {
		close(ch)
		delete(g.activeAcks, k)
	}
	g.stateMu.Unlock()
}

func (g *GuacSession) writeGuac(elems ...string) error {
	payload := encodeGuac(elems...)
	g.wsWriteMu.Lock()
	defer g.wsWriteMu.Unlock()
	_ = g.conn.SetWriteDeadline(time.Now().Add(guacWriteTimeout))
	return g.conn.WriteMessage(websocket.TextMessage, payload)
}

// allocUploadStream allocates a round-robin client stream slot in 1..63 (slot 0 is reserved for STDIN)
// so delayed server acks from STDIN or canceled uploads cannot collide with a newly started upload.
func (g *GuacSession) allocUploadStream() (int, string, error) {
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	const uploadSlots = guacMaxClientStreams - 1
	for off := 0; off < uploadSlots; off++ {
		slot := 1 + (g.nextUploadSlot-1+off)%uploadSlots
		if !g.inUseStreams[slot] {
			g.inUseStreams[slot] = true
			g.nextUploadSlot = 1 + slot%uploadSlots
			return slot, strconv.Itoa(slot), nil
		}
	}
	return -1, "", errors.New("no available guacamole client stream slots")
}

func (g *GuacSession) freeUploadStream(slot int) {
	g.stateMu.Lock()
	g.inUseStreams[slot] = false
	g.stateMu.Unlock()
}

func (g *GuacSession) writeStdinPipe(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	const idx = "0"
	if err := g.writeGuac("pipe", idx, "text/plain", "STDIN"); err != nil {
		return 0, err
	}
	for off := 0; off < len(data); off += guacChunkSize {
		end := off + guacChunkSize
		if end > len(data) {
			end = len(data)
		}
		b64 := base64.StdEncoding.EncodeToString(data[off:end])
		if err := g.writeGuac("blob", idx, b64); err != nil {
			return off, err
		}
	}
	if err := g.writeGuac("end", idx); err != nil {
		return len(data), err
	}
	return len(data), nil
}

func (g *GuacSession) sendResize(cols, rows int) error {
	w := cols * guacCharWidthPx
	h := rows * guacCharHeightPx
	return g.writeGuac("size", strconv.Itoa(w), strconv.Itoa(h))
}

func (g *GuacSession) keepAliveLoop() {
	ticker := time.NewTicker(guacKeepAliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-g.stopCh:
			return
		case <-ticker.C:
			if err := g.writeGuac("nop"); err != nil {
				g.Close("keepalive write failed: " + err.Error())
				return
			}
		}
	}
}

func (g *GuacSession) readLoop() {
	var p guacParser
	for {
		_, payload, err := g.conn.ReadMessage()
		if err != nil {
			reason := "remote closed"
			if !errors.Is(err, net.ErrClosed) {
				reason = err.Error()
			}
			g.markClosed(reason)
			return
		}
		insts, perr := p.feed(string(payload))
		if perr != nil {
			g.markClosed("guacamole protocol error: " + perr.Error())
			return
		}
		for _, inst := range insts {
			g.handleInstruction(inst)
		}
	}
}

func (g *GuacSession) handleInstruction(inst []string) {
	if len(inst) == 0 {
		return
	}
	switch inst[0] {
	case "sync":
		if len(inst) >= 2 {
			_ = g.writeGuac("sync", inst[1])
		}
		g.firstSyncOne.Do(func() { close(g.firstSyncCh) })

	case "pipe":
		if len(inst) >= 4 {
			idx, name := inst[1], inst[3]
			if name == "STDOUT" {
				g.stateMu.Lock()
				g.stdoutStreamIdx = idx
				g.stateMu.Unlock()
				_ = g.writeGuac("ack", idx, "OK", "0")
				g.pipeReadyOne.Do(func() { close(g.pipeReadyCh) })
			} else {
				_ = g.writeGuac("ack", idx, "OK", "0")
			}
		}

	case "filesystem":
		if len(inst) >= 3 {
			g.stateMu.Lock()
			if !g.hasFS {
				g.fsObjIdx = inst[1]
				g.hasFS = true
			}
			g.stateMu.Unlock()
		}

	case "body":
		if len(inst) >= 5 {
			ev := guacBodyEvent{streamIdx: inst[2], mime: inst[3], name: normalizeRemotePath(inst[4])}
			g.stateMu.Lock()
			waiters := g.pendingGets[ev.name]
			if len(waiters) > 0 {
				ch := waiters[0]
				if len(waiters) == 1 {
					delete(g.pendingGets, ev.name)
				} else {
					g.pendingGets[ev.name] = waiters[1:]
				}
				// Register download buffer atomically before readLoop processes any subsequent blob/end.
				dl := newGuacDownload(ev.streamIdx)
				g.activeDownloads[ev.streamIdx] = dl
				ev.dl = dl
				g.stateMu.Unlock()
				ch <- ev
				return
			}
			g.stateMu.Unlock()
			_ = g.writeGuac("ack", ev.streamIdx, "No handler", "519")
		}

	case "blob":
		if len(inst) >= 3 {
			idx, b64 := inst[1], inst[2]
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return
			}
			g.stateMu.Lock()
			isStdout := idx == g.stdoutStreamIdx
			dl := g.activeDownloads[idx]
			g.stateMu.Unlock()

			if isStdout {
				g.appendOutput(raw)
				_ = g.writeGuac("ack", idx, "OK", "0")
				return
			}
			if dl != nil {
				// Ack is sent by guacFileReader.Read after consumption for natural backpressure.
				if !dl.push(raw) {
					g.rejectDownload(dl, "Buffer overflow", "515")
				}
			}
		}

	case "end":
		if len(inst) >= 2 {
			idx := inst[1]
			g.stateMu.Lock()
			if idx == g.stdoutStreamIdx {
				g.stdoutStreamIdx = ""
			}
			dl := g.activeDownloads[idx]
			delete(g.activeDownloads, idx)
			g.stateMu.Unlock()
			if dl != nil {
				dl.finish(nil)
			}
		}

	case "ack":
		if len(inst) >= 4 {
			idx := inst[1]
			code, _ := strconv.Atoi(inst[3])
			g.stateMu.Lock()
			if ch := g.activeAcks[idx]; ch != nil {
				select {
				case ch <- guacAck{code: code, message: inst[2]}:
				default:
				}
			}
			g.stateMu.Unlock()
		}

	case "error":
		msg := "guacamole error"
		if len(inst) >= 2 && inst[1] != "" {
			msg = inst[1]
		}
		if len(inst) >= 3 && inst[2] != "" {
			msg = fmt.Sprintf("%s (code %s)", msg, inst[2])
		}
		g.markClosed(msg)
	}
}

func (g *GuacSession) getFSObj() (string, error) {
	if !g.isAlive() {
		return "", errors.New("session is closed")
	}
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	if !g.hasFS {
		return "", errors.New("filesystem not available on this guacamole session")
	}
	return g.fsObjIdx, nil
}

func (g *GuacSession) requestBody(ctx context.Context, remotePath string) (guacBodyEvent, error) {
	objIdx, err := g.getFSObj()
	if err != nil {
		return guacBodyEvent{}, err
	}
	clean := normalizeRemotePath(remotePath)

	ch := make(chan guacBodyEvent, 1)
	g.stateMu.Lock()
	g.pendingGets[clean] = append(g.pendingGets[clean], ch)
	g.stateMu.Unlock()

	removeWaiter := func() bool {
		g.stateMu.Lock()
		defer g.stateMu.Unlock()
		waiters := g.pendingGets[clean]
		found := false
		for i, w := range waiters {
			if w == ch {
				waiters = append(waiters[:i], waiters[i+1:]...)
				found = true
				break
			}
		}
		if len(waiters) == 0 {
			delete(g.pendingGets, clean)
		} else {
			g.pendingGets[clean] = waiters
		}
		return found
	}

	if err := g.writeGuac("get", objIdx, clean); err != nil {
		if !removeWaiter() {
			if ev, ok := <-ch; ok {
				g.rejectDownload(ev.dl, "Request failed", "515")
			}
		}
		return guacBodyEvent{}, err
	}

	waitCtx := ctx
	if _, hasDL := ctx.Deadline(); !hasDL {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}

	select {
	case ev, ok := <-ch:
		if !ok {
			return guacBodyEvent{}, errors.New("session closed while waiting for file response")
		}
		return ev, nil
	case <-waitCtx.Done():
		if !removeWaiter() {
			// handleInstruction popped ch right as waitCtx expired; reject its newly registered download.
			if ev, ok := <-ch; ok {
				g.rejectDownload(ev.dl, "Timed out", "515")
			}
		}
		return guacBodyEvent{}, fmt.Errorf("request %s: %w", clean, waitCtx.Err())
	}
}

func (g *GuacSession) List(dir string) (string, []FileEntry, error) {
	clean := normalizeRemotePath(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ev, err := g.requestBody(ctx, clean)
	if err != nil {
		return "", nil, err
	}
	if !isGuacDirMime(ev.mime) {
		g.rejectDownload(ev.dl, "Not a directory", "519")
		return "", nil, fmt.Errorf("%s is not a directory (%s)", clean, ev.mime)
	}

	reader := g.acceptDownload(ev.dl)
	defer reader.Close()

	stop := context.AfterFunc(ctx, func() { _ = reader.Close() })
	defer stop()
	raw, err := io.ReadAll(io.LimitReader(reader, 16<<20))
	if ctx.Err() != nil {
		return "", nil, fmt.Errorf("list %s: %w", clean, ctx.Err())
	}
	if err != nil {
		return "", nil, err
	}

	var index map[string]string
	if err := json.Unmarshal(raw, &index); err != nil {
		return "", nil, fmt.Errorf("parse directory index: %w", err)
	}

	entries := make([]FileEntry, 0, len(index))
	for fullPath, mimeType := range index {
		norm := normalizeRemotePath(fullPath)
		if norm == clean {
			continue
		}
		name := path.Base(norm)
		if name == "" || name == "." || name == "/" {
			continue
		}
		isDir := isGuacDirMime(mimeType)
		mode := "-rw-r--r--"
		size := int64(-1)
		if isDir {
			mode = "drwxr-xr-x"
			size = 0
		}
		entries = append(entries, FileEntry{
			Name:  name,
			Size:  size,
			Mode:  mode,
			IsDir: isDir,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return entries[i].Name < entries[j].Name
	})
	return clean, entries, nil
}

func (g *GuacSession) OpenRead(ctx context.Context, remotePath string) (io.ReadCloser, FileEntry, error) {
	clean := normalizeRemotePath(remotePath)
	ev, err := g.requestBody(ctx, clean)
	if err != nil {
		return nil, FileEntry{}, err
	}
	if isGuacDirMime(ev.mime) {
		g.rejectDownload(ev.dl, "Is a directory", "519")
		return nil, FileEntry{}, ErrIsDirectory
	}
	rc := g.acceptDownload(ev.dl)
	return rc, FileEntry{
		Name:  path.Base(clean),
		Size:  -1,
		Mode:  "-rw-r--r--",
		IsDir: false,
	}, nil
}

func (g *GuacSession) acceptDownload(dl *guacDownload) *guacFileReader {
	_ = g.writeGuac("ack", dl.streamIdx, "OK", "0")
	return &guacFileReader{g: g, dl: dl}
}

func (g *GuacSession) rejectDownload(dl *guacDownload, msg, code string) {
	if dl == nil {
		return
	}
	g.stateMu.Lock()
	delete(g.activeDownloads, dl.streamIdx)
	g.stateMu.Unlock()
	dl.finish(errors.New(msg))
	_ = g.writeGuac("ack", dl.streamIdx, msg, code)
}

type guacFileReader struct {
	g   *GuacSession
	dl  *guacDownload
	buf []byte
}

func (r *guacFileReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		chunk, err := r.dl.next()
		if err != nil {
			return 0, err
		}
		r.buf = chunk
		// Acknowledge after taking ownership of this blob to pace guacd.
		_ = r.g.writeGuac("ack", r.dl.streamIdx, "OK", "0")
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *guacFileReader) Close() error {
	r.g.stateMu.Lock()
	delete(r.g.activeDownloads, r.dl.streamIdx)
	r.g.stateMu.Unlock()
	if r.dl.finish(errors.New("download closed")) {
		_ = r.g.writeGuac("ack", r.dl.streamIdx, "Closed", "515")
	}
	return nil
}

func (g *GuacSession) Upload(ctx context.Context, remotePath string, r io.Reader) (int64, error) {
	objIdx, err := g.getFSObj()
	if err != nil {
		return 0, err
	}
	clean := normalizeRemotePath(remotePath)
	slot, idx, err := g.allocUploadStream()
	if err != nil {
		return 0, err
	}
	defer g.freeUploadStream(slot)

	ackCh := make(chan guacAck, 4)
	g.stateMu.Lock()
	g.activeAcks[idx] = ackCh
	g.stateMu.Unlock()
	defer func() {
		g.stateMu.Lock()
		delete(g.activeAcks, idx)
		g.stateMu.Unlock()
	}()

	streamOpen := false
	defer func() {
		if streamOpen {
			_ = g.writeGuac("end", idx)
		}
	}()

	waitAck := func() error {
		timer := time.NewTimer(guacUploadAckTimeout)
		defer timer.Stop()
		select {
		case a, ok := <-ackCh:
			if !ok {
				streamOpen = false
				return errors.New("session closed during upload")
			}
			if a.code != 0 {
				streamOpen = false
				return fmt.Errorf("guacamole upload error (code %d): %s", a.code, a.message)
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("timed out waiting for guacamole upload ack")
		}
	}

	if err := g.writeGuac("put", objIdx, idx, "application/octet-stream", clean); err != nil {
		return 0, err
	}
	streamOpen = true
	if err := waitAck(); err != nil {
		return 0, err
	}

	buf := make([]byte, guacChunkSize)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			b64 := base64.StdEncoding.EncodeToString(buf[:n])
			if err := g.writeGuac("blob", idx, b64); err != nil {
				streamOpen = false
				return written, err
			}
			if err := waitAck(); err != nil {
				return written, err
			}
			written += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return written, rerr
		}
	}

	streamOpen = false
	if err := g.writeGuac("end", idx); err != nil {
		return written, err
	}
	return written, nil
}

func isGuacDirMime(mime string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(mime)), guacIndexMimeSuffix)
}

func normalizeRemotePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "." {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// encodeGuac encodes a Guacamole protocol instruction using UTF-8 rune lengths.
func encodeGuac(elems ...string) []byte {
	var b bytes.Buffer
	for i, e := range elems {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(e)))
		b.WriteByte('.')
		b.WriteString(e)
	}
	b.WriteByte(';')
	return b.Bytes()
}

// guacParser incrementally parses Guacamole wire instructions across arbitrary frame boundaries.
type guacParser struct {
	buf   string
	elems []string
}

func (p *guacParser) feed(chunk string) ([][]string, error) {
	p.buf += chunk
	var out [][]string

	for len(p.buf) > 0 {
		dot := strings.IndexByte(p.buf, '.')
		if dot == -1 {
			break
		}
		runeLen, err := strconv.Atoi(p.buf[:dot])
		if err != nil || runeLen < 0 {
			return out, fmt.Errorf("invalid length prefix %q", p.buf[:dot])
		}

		// Advance runeLen complete UTF-8 runes starting right after '.'.
		pos := dot + 1
		count := 0
		for count < runeLen && pos < len(p.buf) {
			if !utf8.FullRuneInString(p.buf[pos:]) {
				break
			}
			_, sz := utf8.DecodeRuneInString(p.buf[pos:])
			pos += sz
			count++
		}
		// Need runeLen complete runes plus 1 terminator byte (',' or ';').
		if count < runeLen || pos >= len(p.buf) {
			break
		}

		val := p.buf[dot+1 : pos]
		sep := p.buf[pos]
		p.buf = p.buf[pos+1:]
		p.elems = append(p.elems, val)

		switch sep {
		case ',':
			continue
		case ';':
			out = append(out, p.elems)
			p.elems = nil
		default:
			return out, fmt.Errorf("unexpected separator %q", sep)
		}
	}

	return out, nil
}
