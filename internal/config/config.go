package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	DefaultPort     = 17654
	DefaultTaskName = "TTYBridgeHub"
	ModeBridge      = "bridge"
	ModePassthrough = "passthrough"
)

type Config struct {
	Hub    HubConfig    `json:"hub"`
	Shim   ShimConfig   `json:"shim"`
	Client ClientConfig `json:"client"`
}

type HubConfig struct {
	Port   int      `json:"port"`
	Listen []string `json:"listen,omitempty"`
	Token  string   `json:"token"`
}

type ShimConfig struct {
	Mode           string `json:"mode"`
	HoldUntilClose bool   `json:"hold_until_close,omitempty"`
	PuttyPath      string `json:"putty_path,omitempty"`
	WinSCPPath     string `json:"winscp_path,omitempty"`
	HubExePath     string `json:"hub_exe_path,omitempty"`
	TaskName       string `json:"task_name,omitempty"`
}

type ClientConfig struct {
	ServerURL string `json:"server_url,omitempty"`
	Token     string `json:"token,omitempty"`
}

func Dir() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("TTY_BRIDGE_HOME")); envDir != "" {
		return envDir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".tty-bridge"), nil
}

func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

func LogPath(name string) (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func Default() *Config {
	c := &Config{
		Hub: HubConfig{
			Port: DefaultPort,
		},
		Shim: ShimConfig{
			Mode:     ModeBridge,
			TaskName: DefaultTaskName,
		},
	}
	if runtime.GOOS == "windows" {
		c.Shim.PuttyPath = detectFirstExisting(
			`C:\Program Files\PuTTY\putty.exe`,
			`C:\Program Files (x86)\PuTTY\putty.exe`,
		)
		c.Shim.WinSCPPath = detectFirstExisting(
			`C:\Program Files (x86)\Agent\WinSCP\WinSCP.exe`,
			`C:\Program Files (x86)\WinSCP\WinSCP.exe`,
			`C:\Program Files\WinSCP\WinSCP.exe`,
		)
	}
	return c
}

func detectFirstExisting(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func Load() (*Config, error) {
	p, err := Path()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Default(), nil
		}
		return nil, err
	}
	cfg := Default()
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	cfg.normalize()
	return cfg, nil
}

func Save(cfg *Config) error {
	cfg.normalize()
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	p := filepath.Join(dir, "config.json")
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	f, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadOrInitHub loads config and ensures a persistent 32-byte random Hub token exists.
func LoadOrInitHub() (*Config, error) {
	cfg, err := Load()
	if err != nil {
		return nil, err
	}
	if cfg.Hub.Token == "" {
		tok, err := GenerateToken()
		if err != nil {
			return nil, err
		}
		cfg.Hub.Token = tok
		if err := Save(cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func (c *Config) normalize() {
	if c.Hub.Port <= 0 || c.Hub.Port > 65535 {
		c.Hub.Port = DefaultPort
	}
	if c.Shim.Mode != ModeBridge && c.Shim.Mode != ModePassthrough {
		c.Shim.Mode = ModeBridge
	}
	if c.Shim.TaskName == "" {
		c.Shim.TaskName = DefaultTaskName
	}
}

// EffectiveClient returns the target Hub URL and Bearer token for CLI calls.
// It only falls back to the local Hub token when the server URL itself falls back
// to the local loopback Hub, preventing accidental leakage of the local token to remote hosts.
func (c *Config) EffectiveClient() (serverURL, token string) {
	envAddr := strings.TrimRight(strings.TrimSpace(os.Getenv("TTY_BRIDGE_ADDR")), "/")
	envTok := strings.TrimSpace(os.Getenv("TTY_BRIDGE_TOKEN"))

	serverURL = envAddr
	if serverURL == "" {
		serverURL = strings.TrimRight(strings.TrimSpace(c.Client.ServerURL), "/")
	}

	token = envTok
	if token == "" {
		token = strings.TrimSpace(c.Client.Token)
	}

	if serverURL == "" {
		serverURL = "http://127.0.0.1:" + strconv.Itoa(c.Hub.Port)
		if token == "" {
			token = c.Hub.Token
		}
	}
	return serverURL, token
}
