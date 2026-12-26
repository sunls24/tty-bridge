package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sunls24/tty-bridge/internal/config"
	"github.com/sunls24/tty-bridge/internal/parser"
)

const passthroughEnv = "TTY_BRIDGE_PASSTHROUGH"

func main() {
	if os.Getenv(passthroughEnv) == "1" {
		fatalNotice("tty-bridge-shim 检测到递归调用，已中止。请检查 config.json 中的 putty_path / winscp_path 配置。")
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
		logShim("passthrough mode active; forwarding to original client (%s)", parsed.ClientHint)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "当前处于 passthrough 模式，但未配置原版客户端路径")
		return
	}

	if parsed.Passthrough || parsed.Spec == nil {
		logShim("static fail-open (%s): %s", parsed.ClientHint, parsed.PassthroughReason)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "无法识别该启动参数，且未配置原版客户端路径: "+parsed.PassthroughReason)
		return
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", cfg.Hub.Port)
	if err := ensureHubRunning(cfg, baseURL); err != nil {
		logShim("hub unavailable (%v), attempting fail-open", err)
		runOriginalOrAlert(cfg, parsed.ClientHint, args, "Hub 启动失败且未配置原版客户端路径: "+err.Error())
		return
	}

	// Reload config in case Hub just initialized the token on first startup.
	if fresh, err := config.Load(); err == nil && fresh.Hub.Token != "" {
		cfg = fresh
	}

	sessionID, err := createSession(baseURL, cfg.Hub.Token, parsed.Spec)
	if err != nil {
		logShim("create session %s://%s:%d failed: %v", parsed.Spec.Proto, parsed.Spec.Host, parsed.Spec.Port, err)
		fatalNotice(fmt.Sprintf("连接 %s://%s:%d 失败：\n%v", parsed.Spec.Proto, parsed.Spec.Host, parsed.Spec.Port, err))
		os.Exit(1)
	}

	logShim("attached session %s -> %s://%s:%d (user=%s)", sessionID, parsed.Spec.Proto, parsed.Spec.Host, parsed.Spec.Port, parsed.Spec.User)

	toastMsg := fmt.Sprintf("tty-bridge 已连接 %s · %s:%d", sessionID, parsed.Spec.Host, parsed.Spec.Port)
	if cfg.Shim.HoldUntilClose {
		go showToast(toastMsg)
		waitSession(baseURL, cfg.Hub.Token, sessionID)
	} else {
		showToast(toastMsg)
	}
}

func ensureHubRunning(cfg *config.Config, baseURL string) error {
	if isHubHealthy(baseURL) {
		return nil
	}

	// Prefer triggering the installed Scheduled Task so Hub runs cleanly outside bastion Job Objects.
	if cfg.Shim.TaskName != "" {
		if err := triggerScheduledTask(cfg.Shim.TaskName); err == nil {
			if waitHubHealthy(baseURL, 4*time.Second) {
				return nil
			}
		}
	}

	hubExe := resolveHubExe(cfg)
	if hubExe == "" {
		return errors.New("未找到 tty-bridge.exe")
	}
	if err := launchDetachedHub(hubExe); err != nil {
		return err
	}
	if !waitHubHealthy(baseURL, 5*time.Second) {
		return errors.New("Hub 启动超时（5s 内 /healthz 无响应）")
	}
	return nil
}

func resolveHubExe(cfg *config.Config) string {
	if cfg.Shim.HubExePath != "" {
		if _, err := os.Stat(cfg.Shim.HubExePath); err == nil {
			return cfg.Shim.HubExePath
		}
	}
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	candidate := filepath.Join(filepath.Dir(self), "tty-bridge.exe")
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	candidateUnix := filepath.Join(filepath.Dir(self), "tty-bridge")
	if _, err := os.Stat(candidateUnix); err == nil {
		return candidateUnix
	}
	return ""
}

func isHubHealthy(baseURL string) bool {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func waitHubHealthy(baseURL string, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if isHubHealthy(baseURL) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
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

func waitSession(baseURL, token, id string) {
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sessions/"+id+"/wait", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func runOriginalOrAlert(cfg *config.Config, clientHint string, args []string, fallbackMsg string) {
	target := cfg.Shim.PuttyPath
	if clientHint == "winscp" {
		target = cfg.Shim.WinSCPPath
	}
	if target == "" {
		logShim("original client path missing for hint=%s", clientHint)
		fatalNotice(fallbackMsg)
		os.Exit(1)
	}
	if isSameExecutable(target) {
		logShim("refusing recursive passthrough to %s", target)
		fatalNotice("原版客户端路径指向了 tty-bridge-shim 自身，请修正 config.json。")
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

func logShim(format string, args ...any) {
	p, err := config.LogPath("shim.log")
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

func fatalNotice(msg string) {
	showErrorDialog("tty-bridge-shim", msg)
}
