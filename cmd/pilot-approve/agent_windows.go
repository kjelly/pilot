package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// agentPipe is where the Windows OpenSSH agent service listens (AGENT_PIPE_ID
// in Win32-OpenSSH, contrib/win32/win32compat/ssh-agent/agent.c).
const agentPipe = `\\.\pipe\openssh-ssh-agent`

// dialAgent opens the agent's named pipe the way the Win32-OpenSSH client
// does (fileio_connect in contrib/win32/win32compat/fileio.c):
//
//   - SECURITY_IDENTIFICATION lets the service see who is asking but not act
//     as them, should something else have taken the pipe's name.
//   - FILE_FLAG_OVERLAPPED is required, not an optimization: the agent client
//     reads in the background while it writes, and on a synchronous handle
//     the pending read would block the write. os.NewFile supports overlapped
//     handles since Go 1.25.
//
// SSH_AUTH_SOCK is not consulted: under Git Bash or Cygwin it names a socket
// Windows programs cannot open.
func dialAgent() (io.ReadWriteCloser, error) {
	name, err := windows.UTF16PtrFromString(agentPipe)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		switch {
		case err == nil:
			return os.NewFile(uintptr(h), agentPipe), nil
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			return nil, errors.New("the OpenSSH Authentication Agent service is not running; start the ssh-agent service and add your key to it (ssh-add)")
		case !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline):
			return nil, fmt.Errorf("open %s: %w", agentPipe, err)
		}
	}
}
