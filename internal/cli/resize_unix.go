//go:build !windows

package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

func watchTerminalResize(ctx context.Context, fd int, onResize func(cols, rows int)) {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGWINCH)
	defer signal.Stop(ch)

	lastW, lastH, _ := term.GetSize(fd)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			if w, h, err := term.GetSize(fd); err == nil && (w != lastW || h != lastH) {
				lastW, lastH = w, h
				onResize(w, h)
			}
		}
	}
}
