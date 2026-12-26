package hub

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sunls24/tty-bridge/internal/config"
	"github.com/sunls24/tty-bridge/internal/parser"
	"github.com/sunls24/tty-bridge/internal/session"
	"github.com/sunls24/tty-bridge/internal/web"
)

const (
	sessionCookieName = "tty_bridge_session"
	ticketTTL         = 30 * time.Second
	maxTickets        = 64
	maxWebCookies     = 32
	wsWriteTimeout    = 5 * time.Second
)

type Server struct {
	cfg          *config.Config
	cfgMu        sync.Mutex
	manager      *session.Manager
	token        string
	allowedHosts map[string]struct{}

	authMu     sync.Mutex
	tickets    map[string]time.Time
	webCookies map[string]time.Time

	webHandler http.Handler
	upgrader   websocket.Upgrader
	mux        *http.ServeMux
}

func NewServer(cfg *config.Config, allowedHosts map[string]struct{}) *Server {
	s := &Server{
		cfg:          cfg,
		manager:      session.NewManager(),
		token:        cfg.Hub.Token,
		allowedHosts: allowedHosts,
		tickets:      make(map[string]time.Time),
		webCookies:   make(map[string]time.Time),
		webHandler:   web.Handler(),
		mux:          http.NewServeMux(),
	}
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 16384,
		CheckOrigin:     s.checkOrigin,
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) Close() {
	s.manager.CloseAll()
}

func (s *Server) routes() {
	s.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/auth/callback", s.handleAuthCallback)
	s.mux.HandleFunc("/api/v1/web-tickets", s.requireBearerOnly(s.handleCreateTicket))
	s.mux.HandleFunc("/api/v1/mode", s.requireAuth(s.handleMode))
	s.mux.HandleFunc("/api/v1/sessions", s.requireAuth(s.handleSessions))
	s.mux.HandleFunc("/api/v1/sessions/", s.requireAuth(s.handleSessionSub))
	s.mux.HandleFunc("/ws/sessions/", s.requireAuth(s.handleSessionWS))
	s.mux.HandleFunc("/", s.handleWebRoot)
}

func (s *Server) isAllowedHost(host string) bool {
	if len(s.allowedHosts) == 0 {
		return true
	}
	_, ok := s.allowedHosts[strings.ToLower(strings.TrimSpace(host))]
	return ok
}

func (s *Server) checkOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host) && s.isAllowedHost(u.Host)
}

func (s *Server) isBearerValid(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if len(got) == 0 || len(s.token) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) isCookieValid(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	exp, ok := s.webCookies[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.webCookies, c.Value)
		return false
	}
	return true
}

func (s *Server) requireBearerOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isBearerValid(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkOrigin(r) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if !s.isBearerValid(r) && !s.isCookieValid(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleWebRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		if !s.isCookieValid(r) && !s.isBearerValid(r) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui;background:#0d1117;color:#c9d1d9;padding:40px"><h3>tty-bridge 未认证</h3><p>请在终端执行 <code>tty-bridge web</code> 自动打开已认证会话。</p></body></html>`))
			return
		}
	}
	s.webHandler.ServeHTTP(w, r)
}

func (s *Server) handleCreateTicket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ticket, err := randomHex(24)
	if err != nil {
		http.Error(w, "rng failed", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	s.authMu.Lock()
	for k, exp := range s.tickets {
		if now.After(exp) {
			delete(s.tickets, k)
		}
	}
	if len(s.tickets) >= maxTickets {
		s.authMu.Unlock()
		http.Error(w, "too many pending tickets", http.StatusTooManyRequests)
		return
	}
	s.tickets[ticket] = now.Add(ticketTTL)
	s.authMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":     ticket,
		"expires_in": int(ticketTTL.Seconds()),
	})
}

func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		http.Error(w, "missing ticket", http.StatusBadRequest)
		return
	}

	now := time.Now()
	s.authMu.Lock()
	exp, ok := s.tickets[ticket]
	delete(s.tickets, ticket)
	if !ok || now.After(exp) {
		s.authMu.Unlock()
		http.Error(w, "invalid or expired ticket", http.StatusUnauthorized)
		return
	}
	cookieVal, err := randomHex(32)
	if err != nil {
		s.authMu.Unlock()
		http.Error(w, "rng failed", http.StatusInternalServerError)
		return
	}
	if len(s.webCookies) >= maxWebCookies {
		for k, ce := range s.webCookies {
			if now.After(ce) {
				delete(s.webCookies, k)
			}
		}
	}
	s.webCookies[cookieVal] = now.Add(24 * time.Hour)
	s.authMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    cookieVal,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400,
	})
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, "/", http.StatusFound)
}

// handleMode reloads the latest config.json from disk before reading or writing so
// manual edits to other fields (e.g. client paths / listen specs) are never clobbered.
func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	diskCfg, err := config.Load()
	if err != nil {
		diskCfg = s.cfg
	}
	if diskCfg.Hub.Token == "" {
		diskCfg.Hub.Token = s.token
	}

	switch r.Method {
	case http.MethodGet:
		s.cfg.Shim.Mode = diskCfg.Shim.Mode
		writeJSON(w, http.StatusOK, map[string]any{"mode": diskCfg.Shim.Mode})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.Mode != config.ModeBridge && req.Mode != config.ModePassthrough {
			http.Error(w, "mode must be 'bridge' or 'passthrough'", http.StatusBadRequest)
			return
		}
		diskCfg.Shim.Mode = req.Mode
		if err := config.Save(diskCfg); err != nil {
			http.Error(w, "save config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		s.cfg.Shim.Mode = req.Mode
		writeJSON(w, http.StatusOK, map[string]any{"mode": req.Mode})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"sessions": s.manager.List()})
	case http.MethodPost:
		var spec parser.TargetSpec
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&spec); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if spec.Host == "" {
			http.Error(w, "host is required", http.StatusBadRequest)
			return
		}
		if spec.Port == 0 {
			spec.Port = 22
		}
		if spec.Proto == "" {
			spec.Proto = parser.ProtoSSH
		}

		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		meta, err := s.manager.Create(ctx, &spec)
		spec.Password = ""
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, meta)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSessionSub(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	action := ""
	if len(parts) >= 2 {
		action = strings.Join(parts[1:], "/")
	}

	switch action {
	case "":
		switch r.Method {
		case http.MethodGet:
			e, ok := s.manager.Get(id)
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			writeJSON(w, http.StatusOK, e.Meta())
		case http.MethodDelete:
			if err := s.manager.Close(id); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}

	case "wait":
		e, ok := s.manager.Get(id)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		select {
		case <-e.Done():
			writeJSON(w, http.StatusOK, e.Meta())
		case <-r.Context().Done():
			return
		}

	case "send":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sshSess, err := s.manager.GetSSH(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n, next, err := sshSess.Write(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"written": n, "next_offset": next})

	case "read":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sshSess, err := s.manager.GetSSH(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		offset, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
		tail, _ := strconv.Atoi(q.Get("tail"))
		fromLive := q.Get("from_live") == "1" || q.Get("from_live") == "true"
		quietMs, _ := strconv.Atoi(q.Get("wait_quiet_ms"))
		timeoutMs, _ := strconv.Atoi(q.Get("timeout_ms"))
		stripANSI := q.Get("strip_ansi") == "1" || q.Get("strip_ansi") == "true"

		var waitFor *regexp.Regexp
		if pat := q.Get("wait_for"); pat != "" {
			waitFor, err = regexp.Compile(pat)
			if err != nil {
				http.Error(w, "invalid wait_for regex: "+err.Error(), http.StatusBadRequest)
				return
			}
		}

		ctx := r.Context()
		if quietMs > 0 || waitFor != nil {
			if timeoutMs <= 0 {
				timeoutMs = 15000
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
			defer cancel()
		}

		res := sshSess.ReadWait(ctx, offset, tail, fromLive, time.Duration(quietMs)*time.Millisecond, waitFor)
		data := res.Data
		if stripANSI && len(data) > 0 {
			data = []byte(session.StripANSI(string(data)))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"alive":       res.Alive,
			"base_offset": res.BaseOffset,
			"next_offset": res.NextOffset,
			"truncated":   res.Truncated,
			"data_b64":    base64.StdEncoding.EncodeToString(data),
		})

	case "exec":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sshSess, err := s.manager.GetSSH(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		var req struct {
			Command   string `json:"command"`
			TimeoutMs int    `json:"timeout_ms"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.Command) == "" {
			http.Error(w, "command is required", http.StatusBadRequest)
			return
		}
		timeout := 30 * time.Second
		if req.TimeoutMs > 0 {
			timeout = time.Duration(req.TimeoutMs) * time.Millisecond
		}
		res, err := sshSess.Exec(r.Context(), req.Command, timeout)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, res)

	case "resize":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sshSess, err := s.manager.GetSSH(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		var req struct {
			Cols int `json:"cols"`
			Rows int `json:"rows"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := sshSess.Resize(req.Cols, req.Rows); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cols": req.Cols, "rows": req.Rows})

	case "sftp/ls":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sftpSess, err := s.manager.GetSFTP(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		dir, entries, err := sftpSess.List(r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": dir, "entries": entries})

	case "sftp/file":
		sftpSess, err := s.manager.GetSFTP(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		remotePath := r.URL.Query().Get("path")
		if remotePath == "" {
			http.Error(w, "path query parameter is required", http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			n, err := sftpSess.Upload(r.Context(), remotePath, r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"path": remotePath, "written": n})
		case http.MethodGet:
			f, info, err := sftpSess.OpenRead(remotePath)
			if err != nil {
				if errors.Is(err, session.ErrIsDirectory) {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
			if cd := mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(remotePath)}); cd != "" {
				w.Header().Set("Content-Disposition", cd)
			}
			if _, err := session.StreamFile(r.Context(), f, w); err != nil && r.Context().Err() == nil {
				// Abort the HTTP stream so the client detects a truncated transfer instead of 200 OK.
				panic(http.ErrAbortHandler)
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}

	default:
		http.NotFound(w, r)
	}
}

type wsOutMsg struct {
	msgType int
	payload []byte
	closeWS bool
}

func (s *Server) handleSessionWS(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/ws/sessions/")
	id = strings.Trim(id, "/")
	sshSess, err := s.manager.GetSSH(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	snap, base, next, sub := sshSess.Subscribe(tail)
	defer sub.Close()

	resizeCh, cancelResize := sshSess.SubscribeResize()
	defer cancelResize()

	done := make(chan struct{})
	var closeDone sync.Once
	// Closing conn unblocks the reader loop immediately whenever writer or stream pump exits.
	stop := func() {
		closeDone.Do(func() {
			close(done)
			_ = conn.Close()
		})
	}
	defer stop()

	outCh := make(chan wsOutMsg, 128)
	enqueue := func(m wsOutMsg) bool {
		select {
		case <-done:
			return false
		case outCh <- m:
			return true
		default:
			return false
		}
	}

	meta := sshSess.Meta()
	initPayload, _ := json.Marshal(map[string]any{
		"type":        "init",
		"id":          meta.ID,
		"state":       meta.State,
		"cols":        meta.Cols,
		"rows":        meta.Rows,
		"base_offset": base,
		"next_offset": next,
	})
	_ = enqueue(wsOutMsg{msgType: websocket.TextMessage, payload: initPayload})
	if len(snap) > 0 {
		_ = enqueue(wsOutMsg{msgType: websocket.BinaryMessage, payload: snap})
	}

	// Single writer goroutine for gorilla/websocket concurrency safety.
	go func() {
		defer stop()
		ping := time.NewTicker(25 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-done:
				return
			case m := <-outCh:
				_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				if err := conn.WriteMessage(m.msgType, m.payload); err != nil {
					return
				}
				if m.closeWS {
					_ = conn.WriteControl(websocket.CloseMessage,
						websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
						time.Now().Add(time.Second))
					return
				}
			case <-ping.C:
				_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	// Pump PTY live stream and resize notifications to outCh.
	go func() {
		for {
			select {
			case <-done:
				return
			case ev, ok := <-sub.C():
				if !ok {
					if sub.Dropped() {
						dropMsg, _ := json.Marshal(map[string]any{
							"type":   "dropped",
							"reason": "slow consumer",
						})
						if !enqueue(wsOutMsg{msgType: websocket.TextMessage, payload: dropMsg, closeWS: true}) {
							stop()
						}
						return
					}
					m := sshSess.Meta()
					closedMsg, _ := json.Marshal(map[string]any{
						"type":   "closed",
						"reason": m.CloseReason,
					})
					if !enqueue(wsOutMsg{msgType: websocket.TextMessage, payload: closedMsg, closeWS: true}) {
						stop()
					}
					return
				}
				if !enqueue(wsOutMsg{msgType: websocket.BinaryMessage, payload: ev.Data}) {
					stop()
					return
				}
			case sz, ok := <-resizeCh:
				if !ok {
					resizeCh = nil
					continue
				}
				msg, _ := json.Marshal(map[string]any{"type": "resize", "cols": sz[0], "rows": sz[1]})
				if !enqueue(wsOutMsg{msgType: websocket.TextMessage, payload: msg}) {
					stop()
					return
				}
			}
		}
	}()

	// Reader loop handles interactive input & resize.
	conn.SetReadLimit(1 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		return nil
	})
	for {
		mt, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		switch mt {
		case websocket.BinaryMessage:
			_, _, _ = sshSess.Write(payload)
		case websocket.TextMessage:
			var ctrl struct {
				Type    string `json:"type"`
				Data    string `json:"data"`
				DataB64 string `json:"data_b64"`
				Cols    int    `json:"cols"`
				Rows    int    `json:"rows"`
			}
			if json.Unmarshal(payload, &ctrl) != nil {
				continue
			}
			switch ctrl.Type {
			case "input":
				if ctrl.DataB64 != "" {
					if raw, err := base64.StdEncoding.DecodeString(ctrl.DataB64); err == nil {
						_, _, _ = sshSess.Write(raw)
					}
				} else if ctrl.Data != "" {
					_, _, _ = sshSess.Write([]byte(ctrl.Data))
				}
			case "resize":
				_ = sshSess.Resize(ctrl.Cols, ctrl.Rows)
			}
		}
	}
}

// ServeListeners starts HTTP serving on every resolved listen address until ctx is cancelled.
func (s *Server) ServeListeners(ctx context.Context, addrs []string) error {
	if len(addrs) == 0 {
		return errors.New("no listen addresses configured")
	}
	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, prev := range listeners {
				_ = prev.Close()
			}
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
	}

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func(l net.Listener) {
			if err := httpSrv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}(ln)
	}

	select {
	case <-ctx.Done():
		// Close all sessions first so long-polling /wait, /read, /exec, and WS handlers wake up immediately.
		s.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		s.Close()
		_ = httpSrv.Close()
		return err
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
