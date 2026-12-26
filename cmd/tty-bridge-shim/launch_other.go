//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
)

func triggerScheduledTask(_ string) error {
	return os.ErrNotExist
}

func launchDetachedHub(hubExe string) error {
	cmd := exec.Command(hubExe, "hub")
	return cmd.Start()
}

func showErrorDialog(title, msg string) {
	fmt.Fprintf(os.Stderr, "[%s] %s\n", title, msg)
}

func showToast(_ string) {}
