//go:build windows

package cli

import (
	"context"
	"time"

	"golang.org/x/term"
)

func watchTerminalResize(ctx context.Context, fd int, onResize func(cols, rows int)) {
	lastW, lastH, _ := term.GetSize(fd)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if w, h, err := term.GetSize(fd); err == nil && (w != lastW || h != lastH) {
				lastW, lastH = w, h
				onResize(w, h)
			}
		}
	}
}
