package hub_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/sunls24/tty-bridge/internal/cli"
	"github.com/sunls24/tty-bridge/internal/config"
	"github.com/sunls24/tty-bridge/internal/hub"
	"github.com/sunls24/tty-bridge/internal/parser"
)

func TestResolveListenAddrsRejectsUnsafe(t *testing.T) {
	if _, _, err := hub.ResolveListenAddrs([]string{"0.0.0.0:17654"}, 17654); err == nil {
		t.Fatal("expected 0.0.0.0 to be rejected")
	}
	if _, _, err := hub.ResolveListenAddrs([]string{"8.8.8.8:17654"}, 17654); err == nil {
		t.Fatal("expected public IP to be rejected")
	}
	addrs, hosts, err := hub.ResolveListenAddrs(nil, 17654)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "127.0.0.1:17654" {
		t.Fatalf("unexpected addrs: %v", addrs)
	}
	if _, ok := hosts["localhost:17654"]; !ok {
		t.Fatalf("expected localhost in host allowlist: %v", hosts)
	}
	// Unmatched private CIDR must not fail startup (e.g. Parallels VM stopped at boot).
	addrs2, _, err := hub.ResolveListenAddrs([]string{"10.255.254.0/24:17654"}, 17654)
	if err != nil || len(addrs2) != 1 || addrs2[0] != "127.0.0.1:17654" {
		t.Fatalf("expected unmatched CIDR to fall back cleanly to loopback, got addrs=%v err=%v", addrs2, err)
	}
}

func TestEndToEndHubAuthSSHSFTPAndWS(t *testing.T) {
	sftpRoot := t.TempDir()
	sshAddr, stopSSH := startTestSSHServer(t, "ops", "p@ss#123@Encrypted", sftpRoot)
	defer stopSSH()

	t.Setenv("TTY_BRIDGE_HOME", t.TempDir())
	cfg, err := config.LoadOrInitHub()
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewUnstartedServer(nil)
	hostPort := ts.Listener.Addr().String()
	allowedHosts := map[string]struct{}{hostPort: {}}
	srv := hub.NewServer(cfg, allowedHosts)
	defer srv.Close()
	ts.Config.Handler = srv.Handler()
	ts.Start()
	defer ts.Close()

	// 1. DNS Rebinding host rejection
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/healthz", nil)
	req.Host = "evil.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forged Host, got %d", resp.StatusCode)
	}

	// 2. Unauthenticated API rejected
	resp, err = http.Get(ts.URL + "/api/v1/sessions")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 2b. Bearer auth allows chrome-extension Origin; Cookie auth rejects cross-origin.
	extReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/mode", nil)
	extReq.Header.Set("Authorization", "Bearer "+cfg.Hub.Token)
	extReq.Header.Set("Origin", "chrome-extension://abcdefghijklmnop")
	extResp, err := http.DefaultClient.Do(extReq)
	if err != nil {
		t.Fatal(err)
	}
	extResp.Body.Close()
	if extResp.StatusCode != http.StatusOK {
		t.Fatalf("expected Bearer auth with extension Origin to succeed, got %d", extResp.StatusCode)
	}

	// 3. Mode toggle preserves concurrent disk config edits
	client := cli.NewClient(ts.URL, cfg.Hub.Token)
	ctx := context.Background()
	diskCfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	diskCfg.Shim.PuttyPath = `C:\Custom\putty.exe`
	if err := config.Save(diskCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetMode(ctx, config.ModePassthrough); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	afterMode, err := config.Load()
	if err != nil || afterMode.Shim.PuttyPath != `C:\Custom\putty.exe` || afterMode.Shim.Mode != config.ModePassthrough {
		t.Fatalf("mode toggle clobbered disk config: %+v err=%v", afterMode, err)
	}

	// 4. One-time Web Ticket -> HttpOnly Cookie + single-use replay rejection
	ticket, err := client.CreateWebTicket(ctx)
	if err != nil {
		t.Fatalf("CreateWebTicket: %v", err)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cbResp, err := noRedirect.Get(ts.URL + "/auth/callback?ticket=" + ticket)
	if err != nil {
		t.Fatal(err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 on ticket callback, got %d", cbResp.StatusCode)
	}
	var sessionCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == "tty_bridge_session" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict cookie, got %+v", sessionCookie)
	}
	cbReplay, _ := noRedirect.Get(ts.URL + "/auth/callback?ticket=" + ticket)
	cbReplay.Body.Close()
	if cbReplay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed ticket, got %d", cbReplay.StatusCode)
	}

	// 5. SSH session + WS live stream + eager-PTY-echo Exec + close WS shutdown
	host, portStr, _ := net.SplitHostPort(sshAddr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	sshMeta, err := client.CreateSession(ctx, &parser.TargetSpec{
		Proto:    parser.ProtoSSH,
		Host:     host,
		Port:     port,
		User:     "ops",
		Password: "p@ss#123@Encrypted",
	})
	if err != nil {
		t.Fatalf("CreateSession SSH: %v", err)
	}
	if sshMeta.ID != "ssh-1" || sshMeta.State != "alive" {
		t.Fatalf("unexpected ssh meta: %+v", sshMeta)
	}

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/sessions/" + sshMeta.ID
	wsHdr := http.Header{
		"Cookie": []string{sessionCookie.Name + "=" + sessionCookie.Value},
		"Origin": []string{ts.URL},
	}
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, wsHdr)
	if err != nil {
		t.Fatalf("WS dial with cookie failed: %v", err)
	}
	defer wsConn.Close()
	mt, initMsg, err := wsConn.ReadMessage()
	if err != nil || mt != websocket.TextMessage || !strings.Contains(string(initMsg), `"type":"init"`) {
		t.Fatalf("unexpected WS init frame: mt=%d msg=%q err=%v", mt, string(initMsg), err)
	}

	// Exec against eager-echo PTY must strip echoed sentinel lines completely (including trailing semicolon).
	execRes, err := client.Exec(ctx, sshMeta.ID, "echo hello-bridge", 5*time.Second)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if execRes.TimedOut || execRes.ExitCode != 0 || execRes.Output != "hello-bridge" {
		t.Fatalf("unexpected exec result (wanted exact 'hello-bridge'): %+v", execRes)
	}
	execSemi, err := client.Exec(ctx, sshMeta.ID, "echo hello-semi;", 5*time.Second)
	if err != nil || execSemi.TimedOut || execSemi.ExitCode != 0 || execSemi.Output != "hello-semi" {
		t.Fatalf("unexpected exec trailing-semicolon result: %+v err=%v", execSemi, err)
	}

	// Read with explicit offset=0 returns from beginning; from_live wait does not match old history.
	readZero, err := client.Read(ctx, sshMeta.ID, cli.ReadParams{HasOffset: true, Offset: 0})
	if err != nil || !strings.Contains(string(readZero.Data), "Welcome to fake bastion shell") {
		t.Fatalf("expected offset=0 to include welcome banner, got %q err=%v", string(readZero.Data), err)
	}
	readLive, err := client.Read(ctx, sshMeta.ID, cli.ReadParams{FromLive: true, WaitQuietMs: 120, TimeoutMs: 1000})
	if err != nil || len(readLive.Data) != 0 {
		t.Fatalf("expected from_live quiet read to return empty delta, got %q err=%v", string(readLive.Data), err)
	}

	// Close session: WS should promptly receive closed event with reason, terminate, and remove session record.
	if err := client.CloseSession(ctx, sshMeta.ID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	sawClosed := false
	for {
		mt, payload, err := wsConn.ReadMessage()
		if err != nil {
			break
		}
		if mt == websocket.TextMessage && strings.Contains(string(payload), `"type":"closed"`) && strings.Contains(string(payload), "closed by user") {
			sawClosed = true
		}
	}
	if !sawClosed {
		t.Fatal("expected WS to receive closed frame with reason and close promptly")
	}

	if _, err := client.Read(ctx, sshMeta.ID, cli.ReadParams{Tail: 4096}); err == nil {
		t.Fatalf("expected closed session %s to be removed", sshMeta.ID)
	}

	// 6. SFTP persistent session + streaming upload/list/download + directory rejection + UTF-8 filename header
	sftpMeta, err := client.CreateSession(ctx, &parser.TargetSpec{
		Proto:    parser.ProtoSFTP,
		Host:     host,
		Port:     port,
		User:     "ops",
		Password: "p@ss#123@Encrypted",
		Title:    "192.168.107.4",
	})
	if err != nil {
		t.Fatalf("CreateSession SFTP: %v", err)
	}
	if sftpMeta.Title != "192.168.107.4" {
		t.Fatalf("expected sftp title preserved, got %+v", sftpMeta)
	}
	payload := bytes.Repeat([]byte("tty-bridge-sftp-stream-"), 1024)
	subDir := filepath.ToSlash(filepath.Join(sftpRoot, "sub"))
	remoteFile := filepath.ToSlash(filepath.Join(sftpRoot, "sub", "报告-bundle.bin"))
	written, err := client.SFTPUpload(ctx, sftpMeta.ID, remoteFile, bytes.NewReader(payload), int64(len(payload)))
	if err != nil || written != int64(len(payload)) {
		t.Fatalf("SFTPUpload failed: written=%d err=%v", written, err)
	}

	_, entries, err := client.SFTPList(ctx, sftpMeta.ID, subDir)
	if err != nil || len(entries) != 1 || entries[0].Name != "报告-bundle.bin" {
		t.Fatalf("SFTPList unexpected: entries=%+v err=%v", entries, err)
	}

	// Downloading a directory must return HTTP 400 rather than 200 empty body.
	dirReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sessions/"+sftpMeta.ID+"/sftp/file?path="+url.QueryEscape(subDir), nil)
	dirReq.Header.Set("Authorization", "Bearer "+cfg.Hub.Token)
	dirResp, err := http.DefaultClient.Do(dirReq)
	if err != nil {
		t.Fatal(err)
	}
	dirResp.Body.Close()
	if dirResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when downloading a directory, got %d", dirResp.StatusCode)
	}

	// Non-ASCII filename must use standard RFC encoding (no Go \u escapes).
	dlReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sessions/"+sftpMeta.ID+"/sftp/file?path="+url.QueryEscape(remoteFile), nil)
	dlReq.Header.Set("Authorization", "Bearer "+cfg.Hub.Token)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	cd := dlResp.Header.Get("Content-Disposition")
	gotBytes, _ := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || strings.Contains(cd, `\u`) || !strings.Contains(cd, "filename*=utf-8''") {
		t.Fatalf("unexpected download response status=%d cd=%q", dlResp.StatusCode, cd)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("SFTP download content mismatch len=%d", len(gotBytes))
	}

	// 7. Cookie auth rejects cross-origin request.
	badCookieReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sessions", nil)
	badCookieReq.AddCookie(sessionCookie)
	badCookieReq.Header.Set("Origin", "https://evil.example.com")
	badCookieResp, err := http.DefaultClient.Do(badCookieReq)
	if err != nil {
		t.Fatal(err)
	}
	badCookieResp.Body.Close()
	if badCookieResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin cookie request, got %d", badCookieResp.StatusCode)
	}
}

func TestGuacSessionEndToEnd(t *testing.T) {
	guacSrv := startFakeGuacServer(t)
	defer guacSrv.Close()

	t.Setenv("TTY_BRIDGE_HOME", t.TempDir())
	cfg, err := config.LoadOrInitHub()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	hostPort := ts.Listener.Addr().String()
	srv := hub.NewServer(cfg, map[string]struct{}{hostPort: {}})
	defer srv.Close()
	ts.Config.Handler = srv.Handler()
	ts.Start()
	defer ts.Close()

	client := cli.NewClient(ts.URL, cfg.Hub.Token)
	ctx := context.Background()

	spaURL := guacSrv.URL + "/guacamole/#/client?title=SSH-192.168.1.8-01&userid=1&token=test-tok&type=html5"
	meta, err := client.CreateSession(ctx, &parser.TargetSpec{
		Proto:  parser.ProtoGuac,
		URL:    spaURL,
		Cookie: "BHWSID=testcookie",
	})
	if err != nil {
		t.Fatalf("CreateSession guac: %v", err)
	}
	if meta.ID != "guac-1" || meta.Title != "SSH-192.168.1.8-01" || !meta.HasCapability("terminal") || !meta.HasCapability("file") {
		t.Fatalf("unexpected guac meta: %+v", meta)
	}

	// Exec over STDIN/STDOUT pipe.
	execRes, err := client.Exec(ctx, meta.ID, "echo hello-guac", 5*time.Second)
	if err != nil || execRes.TimedOut || execRes.ExitCode != 0 || execRes.Output != "hello-guac" {
		t.Fatalf("unexpected guac exec result: %+v err=%v", execRes, err)
	}

	// Filesystem list (unknown size = -1 for files).
	dir, entries, err := client.SFTPList(ctx, meta.ID, "/")
	if err != nil || dir != "/" || len(entries) != 2 {
		t.Fatalf("unexpected guac list: dir=%q entries=%+v err=%v", dir, entries, err)
	}

	// Chunked download of unknown-size file must not be truncated to 0 bytes.
	var dlBuf bytes.Buffer
	n, err := client.SFTPDownload(ctx, meta.ID, "/hello.txt", &dlBuf)
	if err != nil || n != int64(len("guac-file-content\n")) || dlBuf.String() != "guac-file-content\n" {
		t.Fatalf("unexpected guac download: n=%d body=%q err=%v", n, dlBuf.String(), err)
	}

	// Downloading a directory returns 400.
	dirReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sessions/"+meta.ID+"/sftp/file?path="+url.QueryEscape("/sub"), nil)
	dirReq.Header.Set("Authorization", "Bearer "+cfg.Hub.Token)
	dirResp, err := http.DefaultClient.Do(dirReq)
	if err != nil {
		t.Fatal(err)
	}
	dirResp.Body.Close()
	if dirResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 downloading guac dir, got %d", dirResp.StatusCode)
	}

	// Upload via filesystem put.
	upData := []byte("uploaded-via-guac")
	written, err := client.SFTPUpload(ctx, meta.ID, "/uploaded.txt", bytes.NewReader(upData), int64(len(upData)))
	if err != nil || written != int64(len(upData)) {
		t.Fatalf("guac upload failed: written=%d err=%v", written, err)
	}

	if err := client.CloseSession(ctx, meta.ID); err != nil {
		t.Fatalf("CloseSession guac: %v", err)
	}
}

func guacEncode(elems ...string) []byte {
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

func startFakeGuacServer(t *testing.T) *httptest.Server {
	t.Helper()
	up := websocket.Upgrader{
		Subprotocols: []string{"guacamole"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	files := map[string][]byte{
		"/hello.txt": []byte("guac-file-content\n"),
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/guacamole/websocket-tunnel" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("mode") != "client" {
			http.Error(w, "missing mode=client", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Cookie") != "BHWSID=testcookie" {
			http.Error(w, "missing cookie", http.StatusUnauthorized)
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		_ = conn.WriteMessage(websocket.TextMessage, guacEncode("filesystem", "0", "/"))
		_ = conn.WriteMessage(websocket.TextMessage, guacEncode("sync", "1000"))

		stdinStreams := map[string]*bytes.Buffer{}
		putStreams := map[string]string{}
		stdoutOpen := false
		nextStream := 10

		sendStdout := func(s string) {
			b64 := base64.StdEncoding.EncodeToString([]byte(s))
			_ = conn.WriteMessage(websocket.TextMessage, guacEncode("blob", "1", b64))
		}

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			for _, inst := range parseGuacTest(string(raw)) {
				if len(inst) == 0 {
					continue
				}
				switch inst[0] {
				case "pipe":
					if len(inst) >= 4 && inst[3] == "STDIN" {
						snum, nerr := strconv.Atoi(inst[1])
						if nerr != nil || snum < 0 || snum >= 64 {
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("ack", inst[1], "Invalid stream index", "519"))
							continue
						}
						stdinStreams[inst[1]] = &bytes.Buffer{}
						_ = conn.WriteMessage(websocket.TextMessage, guacEncode("ack", inst[1], "OK", "0"))
					}
				case "put":
					if len(inst) >= 5 {
						snum, nerr := strconv.Atoi(inst[2])
						if nerr != nil || snum < 0 || snum >= 64 {
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("ack", inst[2], "Invalid stream index", "519"))
							continue
						}
						putStreams[inst[2]] = inst[4]
						_ = conn.WriteMessage(websocket.TextMessage, guacEncode("ack", inst[2], "OK", "0"))
					}
				case "blob":
					if len(inst) >= 3 {
						b, _ := base64.StdEncoding.DecodeString(inst[2])
						if buf, ok := stdinStreams[inst[1]]; ok {
							buf.Write(b)
						} else if _, ok := putStreams[inst[1]]; ok {
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("ack", inst[1], "OK", "0"))
						}
					}
				case "end":
					if len(inst) >= 2 {
						if buf, ok := stdinStreams[inst[1]]; ok {
							line := buf.String()
							delete(stdinStreams, inst[1])
							if strings.Contains(line, "482202;2;STDOUT") && !stdoutOpen {
								stdoutOpen = true
								_ = conn.WriteMessage(websocket.TextMessage, guacEncode("pipe", "1", "text/plain", "STDOUT"))
								continue
							}
							if stdoutOpen {
								trimmed := strings.TrimSpace(line)
								trimmed = strings.TrimPrefix(trimmed, "{")
								trimmed = strings.TrimSuffix(trimmed, "}")
								for _, stmt := range strings.Split(trimmed, ";") {
									cmd := strings.TrimSpace(stmt)
									switch {
									case strings.HasPrefix(cmd, "echo __B"):
										rendered := strings.ReplaceAll(strings.TrimPrefix(cmd, "echo "), `""`, "")
										sendStdout(rendered + "\r\n")
									case strings.HasPrefix(cmd, "echo __E"):
										rendered := strings.ReplaceAll(strings.TrimPrefix(cmd, "echo "), `""`, "")
										rendered = strings.ReplaceAll(rendered, "$?", "0")
										sendStdout(rendered + "\r\n")
									case strings.HasPrefix(cmd, "echo "):
										sendStdout(strings.TrimPrefix(cmd, "echo ") + "\r\n")
									}
								}
							}
						}
						delete(putStreams, inst[1])
					}
				case "get":
					if len(inst) >= 3 {
						p := inst[2]
						nextStream++
						sidx := strconv.Itoa(nextStream)
						if p == "/" || p == "/sub" {
							idxMap := map[string]string{
								"/sub":       "application/vnd.glyptodon.guacamole.stream-index+json",
								"/hello.txt": "application/octet-stream",
							}
							data, _ := json.Marshal(idxMap)
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("body", "0", sidx, "application/vnd.glyptodon.guacamole.stream-index+json", p))
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("blob", sidx, base64.StdEncoding.EncodeToString(data)))
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("end", sidx))
						} else if content, ok := files[p]; ok {
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("body", "0", sidx, "application/octet-stream", p))
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("blob", sidx, base64.StdEncoding.EncodeToString(content)))
							_ = conn.WriteMessage(websocket.TextMessage, guacEncode("end", sidx))
						}
					}
				}
			}
		}
	}))
}

func parseGuacTest(s string) [][]string {
	var out [][]string
	var cur []string
	for len(s) > 0 {
		dot := strings.IndexByte(s, '.')
		if dot == -1 {
			break
		}
		n, _ := strconv.Atoi(s[:dot])
		pos := dot + 1
		for i := 0; i < n && pos < len(s); i++ {
			_, sz := utf8.DecodeRuneInString(s[pos:])
			pos += sz
		}
		cur = append(cur, s[dot+1:pos])
		sep := s[pos]
		s = s[pos+1:]
		if sep == ';' {
			out = append(out, cur)
			cur = nil
		}
	}
	return out
}

func startTestSSHServer(t *testing.T, wantUser, wantPass, sftpRoot string) (string, func()) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad credentials")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestSSHConn(rawConn, srvCfg, sftpRoot)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleTestSSHConn(raw net.Conn, cfg *ssh.ServerConfig, sftpRoot string) {
	conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go func() {
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range chReqs {
				switch req.Type {
				case "pty-req", "window-change":
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
				case "shell":
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
					runEagerEchoShell(ch)
					return
				case "subsystem":
					if len(req.Payload) >= 4 {
						n := binary.BigEndian.Uint32(req.Payload[:4])
						if int(4+n) <= len(req.Payload) && string(req.Payload[4:4+n]) == "sftp" {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							_ = os.MkdirAll(sftpRoot, 0o755)
							sftpSrv, err := sftp.NewServer(ch)
							if err == nil {
								_ = sftpSrv.Serve()
							}
							return
						}
					}
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}()
	}
}

// runEagerEchoShell simulates a real Linux PTY line discipline: all arriving input lines
// are echoed immediately BEFORE shell execution prints any output.
func runEagerEchoShell(ch ssh.Channel) {
	_, _ = io.WriteString(ch, "Welcome to fake bastion shell\r\n$ ")
	buf := make([]byte, 4096)
	var pending string
	for {
		n, err := ch.Read(buf)
		if n > 0 {
			chunk := string(buf[:n])
			// Eagerly echo the entire burst just like a kernel PTY.
			_, _ = io.WriteString(ch, strings.ReplaceAll(chunk, "\n", "\r\n"))
			pending += chunk
			for {
				idx := strings.IndexByte(pending, '\n')
				if idx == -1 {
					break
				}
				line := strings.TrimSpace(pending[:idx])
				pending = pending[idx+1:]
				// Unwrap "{ ...; }" compound block and execute semicolon-separated statements.
				line = strings.TrimPrefix(line, "{")
				line = strings.TrimSuffix(line, "}")
				for _, stmt := range strings.Split(line, ";") {
					cmd := strings.TrimSpace(stmt)
					switch {
					case strings.HasPrefix(cmd, "echo __B"):
						rendered := strings.ReplaceAll(strings.TrimPrefix(cmd, "echo "), `""`, "")
						_, _ = io.WriteString(ch, rendered+"\r\n")
					case strings.HasPrefix(cmd, "echo __E"):
						rendered := strings.ReplaceAll(strings.TrimPrefix(cmd, "echo "), `""`, "")
						rendered = strings.ReplaceAll(rendered, "$?", "0")
						_, _ = io.WriteString(ch, rendered+"\r\n")
					case strings.HasPrefix(cmd, "echo "):
						_, _ = io.WriteString(ch, strings.TrimPrefix(cmd, "echo ")+"\r\n")
					}
				}
			}
			_, _ = io.WriteString(ch, "$ ")
		}
		if err != nil {
			return
		}
	}
}
