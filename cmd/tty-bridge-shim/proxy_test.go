package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPConnectProxyAuthAndBannerTunnel(t *testing.T) {
	// Upstream echoes after sending an immediate banner (like SSH-2.0) to ensure no bytes are swallowed.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "SSH-2.0-TestBanner\r\n")
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err == nil && n > 0 {
			_, _ = c.Write(bytes.ToUpper(buf[:n]))
		}
	}()

	ts := httptest.NewServer(newProxyHandler("secret-tok"))
	defer ts.Close()
	proxyAddr := ts.Listener.Addr().String()

	// 1. Unauthenticated CONNECT rejected with 407.
	raw, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(raw, "CONNECT "+upLn.Addr().String()+" HTTP/1.1\r\nHost: "+upLn.Addr().String()+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: http.MethodConnect})
	raw.Close()
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407, got resp=%v err=%v", resp, err)
	}

	// 2. Authenticated CONNECT preserves immediate upstream banner and pipelined client bytes.
	raw2, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	_, _ = io.WriteString(raw2, "CONNECT "+upLn.Addr().String()+" HTTP/1.1\r\nHost: "+upLn.Addr().String()+"\r\nProxy-Authorization: Bearer secret-tok\r\n\r\n")
	br := bufio.NewReader(raw2)
	resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 CONNECT, got resp=%v err=%v", resp2, err)
	}
	banner, err := br.ReadString('\n')
	if err != nil || banner != "SSH-2.0-TestBanner\r\n" {
		t.Fatalf("banner mismatch: %q err=%v", banner, err)
	}
	_, _ = io.WriteString(raw2, "hello")
	echo := make([]byte, 5)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "HELLO" {
		t.Fatalf("echo mismatch: %q err=%v", string(echo), err)
	}
}
