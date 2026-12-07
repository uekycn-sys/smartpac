//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

func openBrowser(rawURL string) {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}
