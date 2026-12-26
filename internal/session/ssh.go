package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sunls24/tty-bridge/internal/parser"
	"github.com/sunls24/tty-bridge/internal/ringbuf"
)

const (
	dialTimeout       = 20 * time.Second
	keepAliveInterval = 30 * time.Second
	keepAliveTimeout  = 10 * time.Second
	keepAliveMaxFails = 3
	maxCollectBytes   = 4 << 20 // 4 MiB cap for single Exec/ReadWait capture
	scanOverlapBytes  = 128
)

func buildSSHClientConfig(spec *parser.TargetSpec) *ssh.ClientConfig {
	supported := ssh.SupportedAlgorithms()
	insecure := ssh.InsecureAlgorithms()

	ciphers := appendUnique(supported.Ciphers, insecure.Ciphers)
	kex := appendUnique(supported.KeyExchanges, insecure.KeyExchanges)
	macs := appendUnique(supported.MACs, insecure.MACs)
	hostKeys := appendUnique(supported.HostKeys, insecure.HostKeys)

	var auths []ssh.AuthMethod
	if spec.Password != "" {
		pw := spec.Password
		auths = append(auths, ssh.Password(pw))

		// KeyboardInteractive: allow empty-question banner rounds without consuming
		// the one-time password attempt, and only send password once to avoid lockout.
		var kbMu sync.Mutex
		usedPassword := false
		auths = append(auths, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			if len(questions) == 0 {
				return []string{}, nil
			}
			kbMu.Lock()
			defer kbMu.Unlock()
			if usedPassword {
				return nil, errors.New("keyboard-interactive asked for additional challenge after password")
			}
			if len(questions) == 1 {
				usedPassword = true
				return []string{pw}, nil
			}
			return nil, fmt.Errorf("unsupported multi-question keyboard-interactive prompt (%d questions)", len(questions))
		}))
	}

	return &ssh.ClientConfig{
		User:              spec.User,
		Auth:              auths,
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
		HostKeyAlgorithms: hostKeys,
		Timeout:           dialTimeout,
		Config: ssh.Config{
			Ciphers:      ciphers,
			KeyExchanges: kex,
			MACs:         macs,
		},
	}
}

func appendUnique(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func dialSSH(ctx context.Context, spec *parser.TargetSpec) (*ssh.Client, error) {
	cfg := buildSSHClientConfig(spec)
	addr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", addr, err)
	}

	type handshakeRes struct {
		conn  ssh.Conn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	resCh := make(chan handshakeRes, 1)
	go func() {
		c, ch, rq, e := ssh.NewClientConn(rawConn, addr, cfg)
		resCh <- handshakeRes{conn: c, chans: ch, reqs: rq, err: e}
	}()

	select {
	case <-ctx.Done():
		_ = rawConn.Close()
		return nil, ctx.Err()
	case r := <-resCh:
		if r.err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("ssh handshake %s: %w", addr, r.err)
		}
		return ssh.NewClient(r.conn, r.chans, r.reqs), nil
	}
}

// startKeepAlive sends SSH keepalives and tolerates SSH_MSG_REQUEST_FAILURE (ok=false, err=nil),
// which many bastion hosts return while alive.
func startKeepAlive(client *ssh.Client, stop <-chan struct{}, onDead func(reason string)) {
	ticker := time.NewTicker(keepAliveInterval)
	defer ticker.Stop()
	fails := 0
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			errCh := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				errCh <- err
			}()
			select {
			case <-stop:
				return
			case err := <-errCh:
				if err != nil {
					fails++
				} else {
					fails = 0
				}
			case <-time.After(keepAliveTimeout):
				fails++
			}
			if fails >= keepAliveMaxFails {
				onDead("keepalive timeout")
				return
			}
		}
	}
}

// SSHSession manages a single native Go SSH PTY session.
type SSHSession struct {
	id      string
	host    string
	port    int
	user    string
	started time.Time

	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	rb     *ringbuf.Buffer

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
	stopKA     chan struct{}
	done       chan struct{}
	closeOnce  sync.Once
	onClose    func(id string)
}

func NewSSHSession(ctx context.Context, id string, spec *parser.TargetSpec, onClose func(id string)) (*SSHSession, error) {
	client, err := dialSSH(ctx, spec)
	if err != nil {
		return nil, err
	}

	sshSess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("new ssh session: %w", err)
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSess.RequestPty("xterm-256color", DefaultRows, DefaultCols, modes); err != nil {
		_ = sshSess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("request pty: %w", err)
	}

	stdin, err := sshSess.StdinPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := sshSess.StdoutPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := sshSess.StderrPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := sshSess.Shell(); err != nil {
		_ = sshSess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("start shell: %w", err)
	}

	s := &SSHSession{
		id:         id,
		host:       spec.Host,
		port:       spec.Port,
		user:       spec.User,
		started:    time.Now(),
		client:     client,
		sess:       sshSess,
		stdin:      stdin,
		rb:         ringbuf.New(ringbuf.DefaultCapacity),
		cols:       DefaultCols,
		rows:       DefaultRows,
		alive:      true,
		resizeSubs: make(map[chan [2]int]struct{}),
		stopKA:     make(chan struct{}),
		done:       make(chan struct{}),
		onClose:    onClose,
	}

	var pumpWG sync.WaitGroup
	pump := func(r io.Reader) {
		defer pumpWG.Done()
		buf := make([]byte, 8192)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				_, _ = s.rb.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}
	pumpWG.Add(2)
	go pump(stdout)
	go pump(stderr)

	go startKeepAlive(client, s.stopKA, func(reason string) {
		s.Close(reason)
	})

	go func() {
		waitErr := sshSess.Wait()
		pumpWG.Wait()
		reason := "remote closed"
		if waitErr != nil {
			reason = waitErr.Error()
		}
		s.markClosed(reason)
	}()

	return s, nil
}

// markClosed updates offline state and closeReason BEFORE closing the ring buffer so
// any awakened readers/WS handlers immediately observe alive=false and the exact reason.
func (s *SSHSession) markClosed(reason string) {
	s.closeOnce.Do(func() {
		now := time.Now()
		s.mu.Lock()
		s.alive = false
		s.closedAt = &now
		if s.closeReason == "" {
			s.closeReason = reason
		}
		for ch := range s.resizeSubs {
			close(ch)
			delete(s.resizeSubs, ch)
		}
		s.mu.Unlock()

		close(s.stopKA)
		_ = s.stdin.Close()
		_ = s.sess.Close()
		_ = s.client.Close()
		s.rb.Close()

		close(s.done)
		if s.onClose != nil {
			s.onClose(s.id)
		}
	})
}

func (s *SSHSession) Close(reason string) {
	if reason == "" {
		reason = "closed by client"
	}
	s.markClosed(reason)
}

func (s *SSHSession) Done() <-chan struct{} { return s.done }

func (s *SSHSession) Meta() Meta {
	base, next := s.rb.Offsets()
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := StateAlive
	if !s.alive {
		st = StateClosed
	}
	return Meta{
		ID:          s.id,
		Proto:       parser.ProtoSSH,
		Host:        s.host,
		Port:        s.port,
		User:        s.user,
		State:       st,
		StartedAt:   s.started,
		ClosedAt:    s.closedAt,
		CloseReason: s.closeReason,
		Cols:        s.cols,
		Rows:        s.rows,
		BaseOffset:  base,
		NextOffset:  next,
	}
}

func (s *SSHSession) Write(data []byte) (int, int64, error) {
	s.mu.RLock()
	alive := s.alive
	s.mu.RUnlock()
	if !alive {
		return 0, 0, errors.New("session is closed")
	}
	s.writeMu.Lock()
	n, err := s.stdin.Write(data)
	s.writeMu.Unlock()
	_, next := s.rb.Offsets()
	return n, next, err
}

// Resize sends WindowChange without holding s.mu across network I/O so stalled connections
// can never deadlock Close() or block Meta() listings.
func (s *SSHSession) Resize(cols, rows int) error {
	if cols < 20 || cols > 500 || rows < 5 || rows > 200 {
		return fmt.Errorf("invalid terminal size %dx%d", cols, rows)
	}
	s.mu.RLock()
	alive := s.alive
	s.mu.RUnlock()
	if !alive {
		return errors.New("session is closed")
	}

	s.resizeMu.Lock()
	err := s.sess.WindowChange(rows, cols)
	s.resizeMu.Unlock()
	if err != nil {
		return err
	}

	s.mu.Lock()
	if !s.alive {
		s.mu.Unlock()
		return errors.New("session is closed")
	}
	s.cols = cols
	s.rows = rows
	for ch := range s.resizeSubs {
		select {
		case ch <- [2]int{cols, rows}:
		default:
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *SSHSession) SubscribeResize() (chan [2]int, func()) {
	ch := make(chan [2]int, 8)
	s.mu.Lock()
	if s.alive {
		s.resizeSubs[ch] = struct{}{}
	} else {
		close(ch)
	}
	s.mu.Unlock()
	cancel := func() {
		s.mu.Lock()
		if _, ok := s.resizeSubs[ch]; ok {
			delete(s.resizeSubs, ch)
			close(ch)
		}
		s.mu.Unlock()
	}
	return ch, cancel
}

func (s *SSHSession) Subscribe(tail int) ([]byte, int64, int64, *ringbuf.Subscription) {
	return s.rb.Subscribe(tail)
}

func (s *SSHSession) Read(offset int64, tail int) ReadResult {
	data, base, next, trunc := s.rb.ReadFrom(offset, tail)
	s.mu.RLock()
	alive := s.alive
	s.mu.RUnlock()
	return ReadResult{
		Data:       data,
		BaseOffset: base,
		NextOffset: next,
		Truncated:  trunc,
		Alive:      alive,
	}
}

// ReadWait reads output from offset/tail (or only new live chunks when fromLive is true),
// waiting until waitFor matches or output remains quiet for waitQuiet.
func (s *SSHSession) ReadWait(ctx context.Context, offset int64, tail int, fromLive bool, waitQuiet time.Duration, waitFor *regexp.Regexp) ReadResult {
	if waitQuiet <= 0 && waitFor == nil {
		return s.Read(offset, tail)
	}

	var collected []byte
	var base, next int64
	var truncated bool
	var sub *ringbuf.Subscription

	if fromLive {
		base, next, sub = s.rb.SubscribeLive()
	} else {
		collected, base, next, truncated, sub = s.rb.SubscribeFrom(offset, tail)
	}
	defer sub.Close()

	var scanBuf string
	if waitFor != nil && len(collected) > 0 {
		scanBuf = StripANSI(string(collected))
		if waitFor.MatchString(scanBuf) {
			return s.finishRead(collected, base, next, truncated)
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
			return s.finishRead(collected, base, next, truncated)
		case <-quietCh:
			return s.finishRead(collected, base, next, truncated)
		case ev, ok := <-sub.C():
			if !ok {
				if sub.Dropped() {
					truncated = true
				}
				return s.finishRead(collected, base, next, truncated)
			}
			if len(collected)+len(ev.Data) > maxCollectBytes {
				truncated = true
				remain := maxCollectBytes - len(collected)
				if remain > 0 {
					collected = append(collected, ev.Data[:remain]...)
				}
				return s.finishRead(collected, base, next, truncated)
			}
			collected = append(collected, ev.Data...)
			next = ev.NextOffset
			if waitFor != nil {
				scanBuf += StripANSI(string(ev.Data))
				if waitFor.MatchString(scanBuf) {
					return s.finishRead(collected, base, next, truncated)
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

func (s *SSHSession) finishRead(data []byte, base, next int64, trunc bool) ReadResult {
	s.mu.RLock()
	alive := s.alive
	s.mu.RUnlock()
	return ReadResult{
		Data:       data,
		BaseOffset: base,
		NextOffset: next,
		Truncated:  trunc,
		Alive:      alive,
	}
}

// Exec runs a command on a ready POSIX shell using start & end split-literal sentinels so
// real PTY eager echo never leaks sentinel lines into captured output, scanning incrementally in O(N).
func (s *SSHSession) Exec(ctx context.Context, command string, timeout time.Duration) (ExecResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	s.execMu.Lock()
	defer s.execMu.Unlock()

	s.mu.RLock()
	alive := s.alive
	s.mu.RUnlock()
	if !alive {
		return ExecResult{}, errors.New("session is closed")
	}

	start := time.Now()
	nonceBytes := make([]byte, 3)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes) // 6 hex chars
	p1, p2 := nonce[:3], nonce[3:]

	// Subscribe live (zero history copy) atomically before writing.
	_, lastOffset, sub := s.rb.SubscribeLive()
	defer func() { sub.Close() }()

	// Single compound POSIX block ensures interactive shells read the entire block
	// before executing anything (zero mid-execution prompts/echoes), while split quotes
	// prevent PTY echo from matching rendered markers.
	trimmed := strings.TrimRight(command, "\r\n")
	trimmedTail := strings.TrimRight(trimmed, " \t")
	var cmdLine string
	if strings.ContainsAny(trimmed, "\n#") || strings.HasSuffix(trimmedTail, ";") || strings.HasSuffix(trimmedTail, "&") {
		cmdLine = fmt.Sprintf("{ echo __B%s\"\"%s__;\n%s\necho __E%s\"\"%s:$?__; }\n", p1, p2, trimmed, p1, p2)
	} else {
		cmdLine = fmt.Sprintf("{ echo __B%s\"\"%s__; %s; echo __E%s\"\"%s:$?__; }\n", p1, p2, trimmed, p1, p2)
	}
	if _, _, err := s.Write([]byte(cmdLine)); err != nil {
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
		// Combine any trailing incomplete ESC sequence from previous chunk.
		sChunk := ansiCarry + string(chunk)
		ansiCarry = ""
		if idx := strings.LastIndexByte(sChunk, '\x1b'); idx != -1 && len(sChunk)-idx < 32 {
			// Hold short trailing escape fragment until next chunk.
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
			// Retain tail within cap so end sentinel is still detected cleanly.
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
					// Slow-consumer drop on a live session: seamlessly resubscribe from lastOffset.
					sub.Close()
					catchup, _, nextOff, _, newSub := s.rb.SubscribeFrom(lastOffset, 0)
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
