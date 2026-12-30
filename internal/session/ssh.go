package session

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sunls24/tty-bridge/internal/parser"
)

const (
	dialTimeout       = 20 * time.Second
	keepAliveInterval = 30 * time.Second
	keepAliveTimeout  = 10 * time.Second
	keepAliveMaxFails = 3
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

// bufferedConn wraps a net.Conn with a bufio.Reader so any bytes pre-read during
// HTTP CONNECT handshake (e.g. an immediate SSH-2.0 banner) are never lost.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func dialTCP(ctx context.Context, addr, proxyAddr, proxyToken string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	if proxyAddr == "" {
		return dialer.DialContext(ctx, "tcp", addr)
	}

	raw, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	} else {
		_ = raw.SetDeadline(time.Now().Add(dialTimeout))
	}

	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if proxyToken != "" {
		req += "Proxy-Authorization: Bearer " + proxyToken + "\r\n"
	}
	req += "\r\n"

	if _, err := io.WriteString(raw, req); err != nil {
		stop()
		_ = raw.Close()
		return nil, fmt.Errorf("proxy connect write: %w", err)
	}

	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	stop()
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("proxy connect read: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = raw.Close()
		return nil, fmt.Errorf("proxy connect %s failed: %s", addr, resp.Status)
	}

	_ = raw.SetDeadline(time.Time{})
	return &bufferedConn{Conn: raw, r: br}, nil
}

func dialSSH(ctx context.Context, spec *parser.TargetSpec) (*ssh.Client, error) {
	cfg := buildSSHClientConfig(spec)
	addr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	rawConn, err := dialTCP(ctx, addr, spec.DialProxy, spec.ProxyToken)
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
	*terminalCore
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stopKA chan struct{}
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

	core := newTerminalCore(id, parser.ProtoSSH, spec.Title, []string{CapTerminal}, spec.Host, spec.Port, spec.User, "", DefaultCols, DefaultRows, onClose)
	s := &SSHSession{
		terminalCore: core,
		client:       client,
		sess:         sshSess,
		stdin:        stdin,
		stopKA:       make(chan struct{}),
	}
	core.writeFn = func(data []byte) (int, error) {
		return s.stdin.Write(data)
	}
	core.resizeFn = func(cols, rows int) error {
		return s.sess.WindowChange(rows, cols)
	}
	core.closeFn = func() {
		close(s.stopKA)
		_ = s.stdin.Close()
		_ = s.sess.Close()
		_ = s.client.Close()
	}

	var pumpWG sync.WaitGroup
	pump := func(r io.Reader) {
		defer pumpWG.Done()
		buf := make([]byte, 8192)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				s.appendOutput(buf[:n])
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
