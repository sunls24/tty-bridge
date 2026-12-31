package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sunls24/tty-bridge/internal/config"
	"github.com/sunls24/tty-bridge/internal/parser"
)

const passthroughEnv = "TTY_BRIDGE_PASSTHROUGH"

var errHubUnauthorized = errors.New("hub unauthorized (token mismatch)")

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--proxy" {
		os.Exit(runProxy())
	}

	if os.Getenv(passthroughEnv) == "1" {
		fatalNotice("tty-bridge-shim 检测到递归调用，已中止，请检查 config.json 中的 putty_path / winscp_path / xshell_path 配置")
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		logShim("load config failed: %v", err)
		cfg = config.Default()
	}

	args := os.Args[1:]
	parsed := parser.Parse(args)

	if cfg.Shim.Mode == config.ModePassthrough {
		logShim("local passthrough mode active; forwarding to original client (%s)", parsed.ClientHint)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "当前处于透传模式，但未配置原版客户端路径")
		return
	}

	if parsed.Passthrough || parsed.Spec == nil {
		logShim("static fail-open (%s): %s", parsed.ClientHint, parsed.PassthroughReason)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "无法识别该启动参数，且未配置原版客户端路径: "+parsed.PassthroughReason)
		return
	}

	baseURL, token := cfg.EffectiveClient()
	mode, err := fetchHubMode(baseURL, token)
	if errors.Is(err, errHubUnauthorized) {
		logShim("hub token rejected (%s)", baseURL)
		fatalNotice("Hub Token 校验失败，请核对 config.json 中的 client.token")
		os.Exit(1)
	}
	if err != nil {
		logShim("hub unreachable (%s: %v), attempting fail-open", baseURL, err)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "无法连接 Hub 且未配置原版客户端路径: "+err.Error())
		return
	}
	if mode == config.ModePassthrough {
		logShim("hub passthrough mode active; forwarding to original client (%s)", parsed.ClientHint)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "Hub 当前处于透传模式，但未配置原版客户端路径")
		return
	}

	if !isLocalHub(baseURL) {
		if err := ensureProxyRunning(); err != nil {
			logShim("local proxy unavailable (%v), attempting fail-open", err)
			runOriginalOrAlert(cfg, parsed.ClientHint, args, "本地代理未就绪且未配置原版客户端路径: "+err.Error())
			return
		}
		parsed.Spec.UseProxy = true
	}

	sessionID, err := createSession(baseURL, token, parsed.Spec)
	if err != nil {
		logShim("create session %s://%s:%d failed: %v", parsed.Spec.Proto, parsed.Spec.Host, parsed.Spec.Port, err)
		fatalNotice(fmt.Sprintf("连接 %s://%s:%d 失败：\n%v", parsed.Spec.Proto, parsed.Spec.Host, parsed.Spec.Port, err))
		os.Exit(1)
	}

	logShim("attached session %s -> %s://%s:%d (user=%s proxy=%v)", sessionID, parsed.Spec.Proto, parsed.Spec.Host, parsed.Spec.Port, parsed.Spec.User, parsed.Spec.UseProxy)
	showToast(fmt.Sprintf("tty-bridge 已连接 %s · %s:%d", sessionID, parsed.Spec.Host, parsed.Spec.Port))
}

func isLocalHub(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func fetchHubMode(baseURL, token string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/mode", nil)
	if err != nil {
		return "", err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", errHubUnauthorized
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("http %d", resp.StatusCode)
	}
	var out struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", err
	}
	return out.Mode, nil
}

func ensureProxyRunning() error {
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", config.DefaultProxyPort)
	if isHealthy(proxyURL) {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := launchDetached(exe, "--proxy"); err != nil {
		return err
	}
	if !waitHealthy(proxyURL, 2500*time.Millisecond) {
		return errors.New("本地代理启动超时")
	}
	return nil
}

func isHealthy(baseURL string) bool {
	client := &http.Client{Timeout: 600 * time.Millisecond}
	resp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func waitHealthy(baseURL string, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if isHealthy(baseURL) {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

func createSession(baseURL, token string, spec *parser.TargetSpec) (string, error) {
	body, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/sessions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBody, &errResp) == nil && errResp.Error != "" {
			return "", errors.New(errResp.Error)
		}
		return "", fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var meta struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(respBody, &meta); err != nil {
		return "", err
	}
	return meta.ID, nil
}

func runOriginalOrAlert(cfg *config.Config, clientHint string, args []string, fallbackMsg string) {
	target := cfg.Shim.PuttyPath
	switch clientHint {
	case "winscp":
		target = cfg.Shim.WinSCPPath
	case "xshell":
		target = cfg.Shim.XshellPath
	case "uri":
		if cfg.Shim.XshellPath != "" {
			target = cfg.Shim.XshellPath
		}
	}
	if target == "" {
		logShim("original client path missing for hint=%s", clientHint)
		fatalNotice(fallbackMsg)
		os.Exit(1)
	}
	if isSameExecutable(target) {
		logShim("refusing recursive passthrough to %s", target)
		fatalNotice("原版客户端路径指向了 tty-bridge-shim 自身，请修正 config.json")
		os.Exit(1)
	}

	cmd := exec.Command(target, args...)
	cmd.Env = append(os.Environ(), passthroughEnv+"=1")
	if err := cmd.Start(); err != nil {
		logShim("start original client %s failed: %v", target, err)
		fatalNotice(fmt.Sprintf("启动原版客户端失败 (%s)：\n%v", target, err))
		os.Exit(1)
	}
}

func isSameExecutable(target string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	fi1, err1 := os.Stat(self)
	fi2, err2 := os.Stat(target)
	if err1 != nil || err2 != nil {
		return false
	}
	return os.SameFile(fi1, fi2)
}

func appendLog(file, format string, args ...any) {
	p, err := config.LogPath(file)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

func logShim(format string, args ...any) {
	appendLog("shim.log", format, args...)
}

func fatalNotice(msg string) {
	showErrorDialog("tty-bridge-shim", msg)
}
