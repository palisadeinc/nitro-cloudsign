//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestInterruptWhileWaitingForInput(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "cloudsignctl")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	buildOutput, err := build.CombinedOutput()
	require.NoError(t, err, "%s", buildOutput)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "seal")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	input := os.NewFile(uintptr(fds[0]), "input")
	writer := os.NewFile(uintptr(fds[1]), "writer")
	defer func() { _ = input.Close() }()
	defer func() { _ = writer.Close() }()
	cmd.Stdin = input
	_, err = writer.Write([]byte(" "))
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	// Observe the queued byte without consuming it. Once it is gone, the
	// command has reached its input read; keeping writer open keeps it there.
	var peek [1]byte
	for ctx.Err() == nil {
		n, _, peekErr := syscall.Recvfrom(fds[0], peek[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		if errors.Is(peekErr, syscall.EAGAIN) || errors.Is(peekErr, syscall.EWOULDBLOCK) {
			break
		}
		if errors.Is(peekErr, syscall.EINTR) {
			continue
		}
		require.NoError(t, peekErr)
		require.Equal(t, 1, n)
		time.Sleep(10 * time.Millisecond)
	}
	require.NoError(t, ctx.Err(), "the command did not reach its input read")
	require.NoError(t, cmd.Process.Signal(os.Interrupt))
	err = cmd.Wait()
	require.NoError(t, ctx.Err(), "the command did not terminate on interrupt")
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	waitStatus, ok := exitErr.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.True(t, waitStatus.Signaled())
	require.Equal(t, syscall.SIGINT, waitStatus.Signal())
	require.Empty(t, stdout.Bytes())
	require.Empty(t, stderr.Bytes())
}
