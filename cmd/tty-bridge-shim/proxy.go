package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sunls24/tty-bridge/internal/config"
)

// runProxy runs a lightweight authenticated HTTP CONNECT TCP forwarder so a remote Hub
// (e.g. on macOS) can dial bastion hosts reachable only inside this host's VPN.
func runProxy() int {
	cfg, err := config.Load()
	if err != nil {
		appendLog("proxy.log", "load config failed: %v", err)
		return 1
	}
	_, token := cfg.EffectiveClient()
	if token == "" {
		appendLog("proxy.log", "missing token in config.json (set client.token)")
		return 1
	}

	port := config.DefaultProxyPort
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		appendLog("proxy.log", "listen :%d failed: %v", port, err)
		return 1
	}
	defer ln.Close()
	appendLog("proxy.log", "proxy listening on :%d", port)

	srv := &http.Server{
		Handler:           newProxyHandler(token),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		appendLog("proxy.log", "proxy exited with error: %v", err)
		return 1
	}
	return 0
}

func newProxyHandler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isProxyTokenValid(r.Header.Get("Proxy-Authorization"), token) {
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}

		target := strings.TrimSpace(r.Host)
		if target == "" {
			http.Error(w, "missing target host", http.StatusBadRequest)
			return
		}

		upstream, err := (&net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}).DialContext(r.Context(), "tcp", target)
		if err != nil {
			appendLog("proxy.log", "dial %s failed: %v", target, err)
			http.Error(w, "dial failed: "+err.Error(), http.StatusBadGateway)
			return
		}

		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		clientConn, bufrw, err := hj.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}

		if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			return
		}
		if err := bufrw.Flush(); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			return
		}

		var closeOnce sync.Once
		closeBoth := func() {
			closeOnce.Do(func() {
				_ = clientConn.Close()
				_ = upstream.Close()
			})
		}
		defer closeBoth()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer closeBoth()
			// Read from bufrw (not raw clientConn) so any pipelined bytes already buffered are forwarded.
			_, _ = io.Copy(upstream, bufrw)
		}()
		go func() {
			defer wg.Done()
			defer closeBoth()
			_, _ = io.Copy(clientConn, upstream)
		}()
		wg.Wait()
	})
}

func isProxyTokenValid(headerVal, expected string) bool {
	if !strings.HasPrefix(headerVal, "Bearer ") || expected == "" {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(headerVal, "Bearer "))
	if len(got) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}
