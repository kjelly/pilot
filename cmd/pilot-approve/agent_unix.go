//go:build !windows

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

// dialAgent connects to the SSH agent's local socket. This is the only
// connection the program makes; the network is a constant so that it cannot
// be anything but a local socket.
func dialAgent() (io.ReadWriteCloser, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set; start an SSH agent and add your key to it (ssh-add)")
	}
	return net.DialTimeout("unix", sock, 5*time.Second)
}
