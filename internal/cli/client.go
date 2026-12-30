package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/term"

	"github.com/sunls24/tty-bridge/internal/parser"
	"github.com/sunls24/tty-bridge/internal/session"
)

const defaultRequestTimeout = 30 * time.Second

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func NewClient(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:   strings.TrimSpace(token),
		// Single shared client with no fixed timeout; per-call deadlines are enforced via context.
		HTTP: &http.Client{},
	}
}

func withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	ctx, cancel := withDefaultTimeout(ctx, defaultRequestTimeout)
	defer cancel()

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return formatHTTPError(resp.StatusCode, data)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func formatHTTPError(code int, body []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return fmt.Errorf("http %d: %s", code, e.Error)
	}
	return fmt.Errorf("http %d: %s", code, strings.TrimSpace(string(body)))
}

func (c *Client) ListSessions(ctx context.Context) ([]session.Meta, error) {
	var resp struct {
		Sessions []session.Meta `json:"sessions"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/sessions", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

func (c *Client) CreateSession(ctx context.Context, spec *parser.TargetSpec) (session.Meta, error) {
	var meta session.Meta
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/sessions", spec, &meta)
	return meta, err
}

func (c *Client) CloseSession(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/sessions/"+url.PathEscape(id), nil, nil)
}

func (c *Client) CloseAllSessions(ctx context.Context) (int, error) {
	var resp struct {
		Closed int `json:"closed"`
	}
	err := c.doJSON(ctx, http.MethodDelete, "/api/v1/sessions", nil, &resp)
	return resp.Closed, err
}

func (c *Client) Send(ctx context.Context, id string, payload []byte) (int, int64, error) {
	ctx, cancel := withDefaultTimeout(ctx, defaultRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/sessions/"+url.PathEscape(id)+"/send", bytes.NewReader(payload))
	if err != nil {
		return 0, 0, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return 0, 0, formatHTTPError(resp.StatusCode, data)
	}
	var out struct {
		Written    int   `json:"written"`
		NextOffset int64 `json:"next_offset"`
	}
	_ = json.Unmarshal(data, &out)
	return out.Written, out.NextOffset, nil
}

type ReadParams struct {
	Offset      int64
	HasOffset   bool
	Tail        int
	FromLive    bool
	WaitQuietMs int
	WaitFor     string
	TimeoutMs   int
	StripANSI   bool
}

type ReadResponse struct {
	Alive      bool   `json:"alive"`
	BaseOffset int64  `json:"base_offset"`
	NextOffset int64  `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	DataB64    string `json:"data_b64"`
	Data       []byte `json:"-"`
}

func (c *Client) Read(ctx context.Context, id string, p ReadParams) (ReadResponse, error) {
	q := url.Values{}
	if p.Tail > 0 {
		q.Set("tail", strconv.Itoa(p.Tail))
	} else if p.HasOffset || p.Offset > 0 {
		q.Set("offset", strconv.FormatInt(p.Offset, 10))
	}
	if p.FromLive {
		q.Set("from_live", "1")
	}
	if p.WaitQuietMs > 0 {
		q.Set("wait_quiet_ms", strconv.Itoa(p.WaitQuietMs))
	}
	if p.WaitFor != "" {
		q.Set("wait_for", p.WaitFor)
	}
	if p.TimeoutMs > 0 {
		q.Set("timeout_ms", strconv.Itoa(p.TimeoutMs))
	}
	if p.StripANSI {
		q.Set("strip_ansi", "1")
	}

	reqTimeout := defaultRequestTimeout
	if p.TimeoutMs > 0 {
		if cand := time.Duration(p.TimeoutMs+5000) * time.Millisecond; cand > reqTimeout {
			reqTimeout = cand
		}
	}
	ctx, cancel := withDefaultTimeout(ctx, reqTimeout)
	defer cancel()

	var out ReadResponse
	path := "/api/v1/sessions/" + url.PathEscape(id) + "/read"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return out, err
	}
	if out.DataB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(out.DataB64)
		if err != nil {
			return out, err
		}
		out.Data = raw
	}
	return out, nil
}

func (c *Client) Exec(ctx context.Context, id, command string, timeout time.Duration) (session.ExecResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := withDefaultTimeout(ctx, timeout+10*time.Second)
	defer cancel()

	var out session.ExecResult
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/sessions/"+url.PathEscape(id)+"/exec", map[string]any{
		"command":    command,
		"timeout_ms": int(timeout.Milliseconds()),
	}, &out)
	return out, err
}

func (c *Client) GetMode(ctx context.Context) (string, error) {
	var resp struct {
		Mode string `json:"mode"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/mode", nil, &resp)
	return resp.Mode, err
}

func (c *Client) SetMode(ctx context.Context, mode string) (string, error) {
	var resp struct {
		Mode string `json:"mode"`
	}
	err := c.doJSON(ctx, http.MethodPut, "/api/v1/mode", map[string]string{"mode": mode}, &resp)
	return resp.Mode, err
}

func (c *Client) CreateWebTicket(ctx context.Context) (string, error) {
	var resp struct {
		Ticket string `json:"ticket"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/web-tickets", nil, &resp)
	return resp.Ticket, err
}

func (c *Client) SFTPList(ctx context.Context, id, remoteDir string) (string, []session.FileEntry, error) {
	path := "/api/v1/sessions/" + url.PathEscape(id) + "/sftp/ls"
	if remoteDir != "" {
		path += "?path=" + url.QueryEscape(remoteDir)
	}
	var resp struct {
		Path    string              `json:"path"`
		Entries []session.FileEntry `json:"entries"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return "", nil, err
	}
	return resp.Path, resp.Entries, nil
}

func (c *Client) SFTPUpload(ctx context.Context, id, remotePath string, r io.Reader, contentLen int64) (int64, error) {
	u := c.BaseURL + "/api/v1/sessions/" + url.PathEscape(id) + "/sftp/file?path=" + url.QueryEscape(remotePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, r)
	if err != nil {
		return 0, err
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return 0, formatHTTPError(resp.StatusCode, data)
	}
	var out struct {
		Written int64 `json:"written"`
	}
	_ = json.Unmarshal(data, &out)
	return out.Written, nil
}

func (c *Client) SFTPDownload(ctx context.Context, id, remotePath string, w io.Writer) (int64, error) {
	u := c.BaseURL + "/api/v1/sessions/" + url.PathEscape(id) + "/sftp/file?path=" + url.QueryEscape(remotePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return 0, formatHTTPError(resp.StatusCode, data)
	}
	return io.Copy(w, resp.Body)
}

func (c *Client) StreamWS(ctx context.Context, id string, tail int, interactive bool, out io.Writer) error {
	var stdinFd int
	if interactive {
		stdinFd = int(os.Stdin.Fd())
		if !term.IsTerminal(stdinFd) {
			return fmt.Errorf("interactive mode (-i) requires a TTY terminal")
		}
	}

	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	default:
		u.Scheme = "ws"
	}
	u.Path = "/ws/sessions/" + url.PathEscape(id)
	if tail > 0 {
		q := url.Values{}
		q.Set("tail", strconv.Itoa(tail))
		u.RawQuery = q.Encode()
	}

	hdr := http.Header{}
	if c.Token != "" {
		hdr.Set("Authorization", "Bearer "+c.Token)
	}
	conn, resp, err := websocket.DefaultDialer.DialContext(ctx, u.String(), hdr)
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return formatHTTPError(resp.StatusCode, body)
		}
		return err
	}
	defer conn.Close()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		<-runCtx.Done()
		_ = conn.Close()
	}()

	if interactive {
		oldState, err := term.MakeRaw(stdinFd)
		if err != nil {
			return fmt.Errorf("enter raw terminal mode: %w", err)
		}
		var detached atomic.Bool
		defer func() {
			_ = term.Restore(stdinFd, oldState)
			if detached.Load() || ctx.Err() != nil {
				fmt.Fprintf(out, "\r\n\033[33m[tty-bridge] 已脱离 %s（远端会话保持在线）\033[0m\r\n", id)
			}
		}()

		fmt.Fprintf(out, "\033[1;33m[tty-bridge] 交互模式已接入 %s（按 Ctrl+] 脱离，不关闭远端会话）\033[0m\r\n", id)

		var wsWriteMu sync.Mutex
		sendResize := func(cols, rows int) {
			msg, _ := json.Marshal(map[string]any{"type": "resize", "cols": cols, "rows": rows})
			wsWriteMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_ = conn.WriteMessage(websocket.TextMessage, msg)
			wsWriteMu.Unlock()
		}

		if w, h, err := term.GetSize(stdinFd); err == nil && w > 0 && h > 0 {
			sendResize(w, h)
		}
		go watchTerminalResize(runCtx, stdinFd, sendResize)

		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := os.Stdin.Read(buf)
				if n > 0 {
					chunk := buf[:n]
					// Ctrl+] (0x1d) detaches cleanly without closing the remote session.
					if idx := bytes.IndexByte(chunk, 0x1d); idx != -1 {
						if idx > 0 {
							wsWriteMu.Lock()
							_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
							_ = conn.WriteMessage(websocket.BinaryMessage, chunk[:idx])
							wsWriteMu.Unlock()
						}
						detached.Store(true)
						cancel()
						return
					}
					wsWriteMu.Lock()
					_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
					werr := conn.WriteMessage(websocket.BinaryMessage, chunk)
					wsWriteMu.Unlock()
					if werr != nil {
						return
					}
				}
				if err != nil {
					cancel()
					return
				}
			}
		}()
	}

	for {
		mt, payload, err := conn.ReadMessage()
		if err != nil {
			if runCtx.Err() != nil || websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				return nil
			}
			return err
		}
		switch mt {
		case websocket.BinaryMessage:
			if _, werr := out.Write(payload); werr != nil {
				return werr
			}
		case websocket.TextMessage:
			var ctrl struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(payload, &ctrl) == nil {
				switch ctrl.Type {
				case "closed":
					fmt.Fprintf(out, "\r\n\033[33m[tty-bridge] 会话已关闭: %s\033[0m\r\n", ctrl.Reason)
					return nil
				case "dropped":
					fmt.Fprintf(out, "\r\n\033[33m[tty-bridge] 输出过快导致流断开 (%s)，请重新 watch\033[0m\r\n", ctrl.Reason)
					return nil
				}
			}
		}
	}
}
