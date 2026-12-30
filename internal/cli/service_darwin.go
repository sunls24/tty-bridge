//go:build darwin

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sunls24/tty-bridge/internal/config"
)

const launchdLabel = "com.tty-bridge.hub"

func cmdService(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: tty-bridge service <install|uninstall>")
	}
	switch args[0] {
	case "install":
		return installLaunchd()
	case "uninstall":
		return uninstallLaunchd()
	default:
		return fmt.Errorf("unknown service action %q (expected install or uninstall)", args[0])
	}
}

func launchdPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist"), nil
}

func installLaunchd() error {
	if _, err := config.LoadOrInitHub(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	logPath, err := config.LogPath("hub.log")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	plistPath, err := launchdPlistPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return err
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>hub</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, launchdLabel, xmlEscape(exe), xmlEscape(logPath), xmlEscape(logPath))

	domain := "gui/" + strconv.Itoa(os.Getuid())
	serviceTarget := domain + "/" + launchdLabel
	if exec.Command("launchctl", "bootout", serviceTarget).Run() == nil {
		// launchctl bootout tears down the previous job asynchronously; wait until unloaded before bootstrap.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if exec.Command("launchctl", "print", serviceTarget).Run() != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return err
	}

	if out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	fmt.Printf("已安装并启动常驻服务: %s\n日志: %s\n", plistPath, logPath)
	return nil
}

func uninstallLaunchd() error {
	plistPath, err := launchdPlistPath()
	if err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	_ = exec.Command("launchctl", "bootout", domain+"/"+launchdLabel).Run()
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Printf("已卸载常驻服务: %s\n", plistPath)
	return nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}
