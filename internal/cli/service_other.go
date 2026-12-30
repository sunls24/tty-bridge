//go:build !darwin

package cli

import "fmt"

func cmdService(_ []string) error {
	return fmt.Errorf("service install/uninstall is only supported on macOS (launchd)")
}
