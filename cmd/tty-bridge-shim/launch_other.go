//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
)

func launchDetached(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	return cmd.Start()
}

func showErrorDialog(title, msg string) {
	fmt.Fprintf(os.Stderr, "[%s] %s\n", title, msg)
}

func showToast(_ string) {}
