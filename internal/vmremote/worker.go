package vmremote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// Manager is what a worker runs requests against; *vmtarget.Manager
// implements it.
type Manager interface {
	Up(ctx context.Context, opt vmtarget.Options) (*vmtarget.Target, error)
	Get(ctx context.Context, name string) (*vmtarget.Target, error)
	List(ctx context.Context) ([]vmtarget.Target, error)
	Down(ctx context.Context, name string) error
	ExecStdin(ctx context.Context, name string, argv []string, stdin io.Reader) (*vmtarget.CommandResult, error)
	Snapshot(ctx context.Context, name, tag string) error
	Rollback(ctx context.Context, name, tag string) error
	Reset(ctx context.Context, name string) error
	ResizeDisk(ctx context.Context, name string, newGB int) error
}

var _ Manager = (*vmtarget.Manager)(nil)

// Serve reads one request from in, runs it against m and writes one
// response to out. Nothing else is written to out: progress and diagnostics
// belong on stderr. It returns an error only when the response cannot be
// written; a failed operation is a response with OK false.
func Serve(ctx context.Context, in io.Reader, out io.Writer, m Manager) error {
	resp := handle(ctx, in, m)
	resp.V = ProtocolVersion
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("vmremote: encode the response: %w", err)
	}
	if _, err := out.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("vmremote: write the response: %w", err)
	}
	return nil
}

func invalid(format string, a ...any) Response {
	return Response{Error: &Error{Kind: KindInvalidRequest, Message: fmt.Sprintf(format, a...)}}
}

// failure maps an error of the Manager to the kind the controller acts on.
func failure(err error) Response {
	kind := KindFailed
	switch {
	case errors.Is(err, vmtarget.ErrNotFound):
		kind = KindNotFound
	case errors.Is(err, vmtarget.ErrUUIDMismatch):
		kind = KindUUIDMismatch
	}
	return Response{Error: &Error{Kind: kind, Message: err.Error()}}
}

func handle(ctx context.Context, in io.Reader, m Manager) Response {
	data, err := io.ReadAll(io.LimitReader(in, MaxRequestBytes+1))
	if err != nil {
		return invalid("read the request: %v", err)
	}
	if len(data) > MaxRequestBytes {
		return invalid("the request exceeds %d bytes", MaxRequestBytes)
	}
	var req Request
	if err := decodeStrict(data, &req); err != nil {
		return invalid("decode the request: %v", err)
	}
	if req.V != ProtocolVersion {
		return invalid("protocol version %d, this worker speaks %d", req.V, ProtocolVersion)
	}
	if req.Op != OpList && req.Name == "" {
		return invalid("op %q needs a name", req.Op)
	}
	args := func(v any) error {
		if len(req.Args) == 0 {
			return fmt.Errorf("op %q needs args", req.Op)
		}
		if err := decodeStrict(req.Args, v); err != nil {
			return fmt.Errorf("decode the args of %q: %w", req.Op, err)
		}
		return nil
	}
	noArgs := func() error {
		if len(req.Args) != 0 && !bytes.Equal(bytes.TrimSpace(req.Args), []byte("null")) {
			return fmt.Errorf("op %q takes no args", req.Op)
		}
		return nil
	}
	target := func(t *vmtarget.Target, err error) Response {
		if err != nil {
			return failure(err)
		}
		if err := ensureHostKey(ctx, m, t); err != nil {
			return failure(err)
		}
		return Response{OK: true, Target: &Target{Target: *t}}
	}
	done := func(err error) Response {
		if err != nil {
			return failure(err)
		}
		return Response{OK: true}
	}

	switch req.Op {
	case OpUp:
		var a UpArgs
		if err := args(&a); err != nil {
			return invalid("%v", err)
		}
		return target(m.Up(ctx, vmtarget.Options{
			Name: req.Name, BaseImage: a.BaseImage, SSHUser: a.SSHUser,
			VCPUs: a.VCPUs, MemoryMB: a.MemoryMB, DiskGB: a.DiskGB, Network: a.Network,
			Hosts: a.Hosts, SSHTimeout: a.SSHTimeout, BootTimeout: a.BootTimeout,
			KeepOnFailure: a.KeepOnFailure, ExtraAuthorizedKeys: a.ExtraAuthorizedKeys,
			// The controller reaches the guest only through the host key
			// pinned from this answer, and recognises its domain only by the
			// UUID, so an Up that cannot read either is a failed Up (torn
			// down, or kept), not a running target the controller cannot
			// use. The worker decides this: it is not an argument of the
			// request.
			RequireIdentity: true,
		}))
	case OpGet:
		if err := noArgs(); err != nil {
			return invalid("%v", err)
		}
		return target(m.Get(ctx, req.Name))
	case OpList:
		if err := noArgs(); err != nil {
			return invalid("%v", err)
		}
		if req.Name != "" {
			return invalid("op %q takes no name", req.Op)
		}
		all, err := m.List(ctx)
		if err != nil {
			return failure(err)
		}
		out := make([]Target, len(all))
		for i := range all {
			out[i] = Target{Target: all[i]}
		}
		return Response{OK: true, Targets: out}
	case OpDown:
		if err := noArgs(); err != nil {
			return invalid("%v", err)
		}
		return done(m.Down(ctx, req.Name))
	case OpExec:
		var a ExecArgs
		if err := args(&a); err != nil {
			return invalid("%v", err)
		}
		if len(a.Argv) == 0 {
			return invalid("op %q needs argv", req.Op)
		}
		var stdin io.Reader
		if len(a.Stdin) > 0 {
			stdin = bytes.NewReader(a.Stdin)
		}
		res, err := m.ExecStdin(ctx, req.Name, a.Argv, stdin)
		if err != nil {
			return failure(err)
		}
		return Response{OK: true, Exec: &ExecResult{Stdout: []byte(res.Stdout), Stderr: []byte(res.Stderr), ExitCode: res.ExitCode}}
	case OpSnapshot:
		var a TagArgs
		if err := args(&a); err != nil {
			return invalid("%v", err)
		}
		return done(m.Snapshot(ctx, req.Name, a.Tag))
	case OpRollback:
		var a TagArgs
		if err := args(&a); err != nil {
			return invalid("%v", err)
		}
		if err := m.Rollback(ctx, req.Name, a.Tag); err != nil {
			return failure(err)
		}
		return target(m.Get(ctx, req.Name))
	case OpReset:
		if err := noArgs(); err != nil {
			return invalid("%v", err)
		}
		if err := m.Reset(ctx, req.Name); err != nil {
			return failure(err)
		}
		return target(m.Get(ctx, req.Name))
	case OpResizeDisk:
		var a ResizeArgs
		if err := args(&a); err != nil {
			return invalid("%v", err)
		}
		return done(m.ResizeDisk(ctx, req.Name, a.NewGB))
	default:
		return invalid("unknown op %q", req.Op)
	}
}

// ensureHostKey fills in the host key of a running target that has none
// recorded (Up could not read it, or the target predates host keys): the
// controller pins it, so a target it can connect to is never answered
// without one. A target without an IP yet (an Up still in progress, whose
// connection was cut) has nothing to connect to and is answered as it is,
// so down can find it.
func ensureHostKey(ctx context.Context, m Manager, t *vmtarget.Target) error {
	if t.Status != vmtarget.StatusRunning || t.HostKey != "" || t.IP == "" {
		return nil
	}
	res, err := m.ExecStdin(ctx, t.Name, vmtarget.HostKeyCommand, nil)
	if err != nil {
		return fmt.Errorf("read the guest host key of %s: %w", t.Name, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("read the guest host key of %s: exit %d: %s", t.Name, res.ExitCode, res.Stderr)
	}
	key, err := vmtarget.ParseHostKey(res.Stdout)
	if err != nil {
		return err
	}
	t.HostKey = key
	return nil
}

// Fail writes the response of a worker that cannot serve at all (its
// Manager could not be built), so the controller gets the reason instead
// of "no response".
func Fail(out io.Writer, err error) error {
	data, merr := json.Marshal(Response{V: ProtocolVersion, Error: &Error{Kind: KindFailed, Message: err.Error()}})
	if merr != nil {
		return merr
	}
	_, werr := out.Write(append(data, '\n'))
	return werr
}
