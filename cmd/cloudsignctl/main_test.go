package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/palisadeinc/nitro-cloudsign/v2/configblob"
	"github.com/stretchr/testify/require"
)

// A stateful fake exercises command output through the real Open function.
type wrappingKey struct {
	key [32]byte
	err error
}

func (k *wrappingKey) Wrap(_ context.Context, _ string, key [32]byte, _ map[string]string) ([]byte, error) {
	k.key = key
	return []byte("wrapped"), k.err
}

func (k *wrappingKey) Unwrap(context.Context, string, []byte, map[string]string) ([32]byte, error) {
	return k.key, nil
}

func inputConfig(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(configblob.Config{Version: 1, KeyARN: "arn:aws:kms:eu-west-2:123456789012:key/12345678-1234-1234-1234-123456789012", Pairing: configblob.PairingKey{DeviceID: "device", ClientID: "client", ClientSecret: "secret", Auth0Domain: "tenant.auth0.com", Auth0Audience: "audience"}, DBDataSource: "postgres://user:password@db:5432/cloudsign?sslmode=verify-full", TSMDBDataSource: "postgres://user:password@db:5432/tsm?sslmode=verify-full", TSMType: "legacy", APIAddress: "https://api.example.com", SignModeActive: true, Sequence: 1})
	require.NoError(t, err)
	return b
}

func TestRun(t *testing.T) {
	k := &wrappingKey{}
	var out bytes.Buffer
	factory := func(_ context.Context, region string) (configblob.KeyWrapper, error) {
		require.Equal(t, "eu-west-2", region)
		return k, nil
	}
	require.NoError(t, run(t.Context(), []string{"seal"}, bytes.NewReader(inputConfig(t)), &out, io.Discard, factory))
	got, err := configblob.Open(t.Context(), out.Bytes(), k)
	require.NoError(t, err)
	require.Equal(t, "https://api.example.com", got.APIAddress)
	for _, in := range [][]byte{[]byte("{}"), append(inputConfig(t), 'x'), bytes.Repeat([]byte{' '}, configblob.MaxConfigSize+1)} {
		out.Reset()
		called := false
		err = run(t.Context(), []string{"seal"}, bytes.NewReader(in), &out, io.Discard, func(context.Context, string) (configblob.KeyWrapper, error) { called = true; return k, nil })
		require.Error(t, err)
		require.False(t, called)
		require.Empty(t, out.Bytes())
	}
	for _, name := range []string{"factory", "wrap", "read", "write"} {
		t.Run(name, func(t *testing.T) {
			sentinel := errors.New("injected error")
			out.Reset()
			makeWrapper := func(context.Context, string) (configblob.KeyWrapper, error) {
				if name == "factory" {
					return nil, sentinel
				}
				if name == "wrap" {
					return &wrappingKey{err: sentinel}, nil
				}
				return &wrappingKey{}, nil
			}
			var err error
			switch name {
			case "read":
				err = run(t.Context(), []string{"seal"}, failingIO{sentinel}, &out, io.Discard, makeWrapper)
			case "write":
				err = run(t.Context(), []string{"seal"}, bytes.NewReader(inputConfig(t)), failingIO{sentinel}, io.Discard, makeWrapper)
			default:
				err = run(t.Context(), []string{"seal"}, bytes.NewReader(inputConfig(t)), &out, io.Discard, makeWrapper)
			}
			require.ErrorIs(t, err, sentinel)
			require.NotContains(t, err.Error(), "password")
		})
	}
}

type failingIO struct{ err error }

func (f failingIO) Read([]byte) (int, error)  { return 0, f.err }
func (f failingIO) Write([]byte) (int, error) { return 0, f.err }

func TestRunShortWrite(t *testing.T) {
	err := run(t.Context(), []string{"seal"}, bytes.NewReader(inputConfig(t)), shortWriter{}, io.Discard, func(context.Context, string) (configblob.KeyWrapper, error) { return &wrappingKey{}, nil })
	require.ErrorIs(t, err, io.ErrShortWrite)
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }

func TestRunInputSizeBoundary(t *testing.T) {
	p := inputConfig(t)
	p = append(bytes.Repeat([]byte{' '}, configblob.MaxConfigSize-len(p)), p...)
	var out bytes.Buffer
	calls := 0
	factory := func(context.Context, string) (configblob.KeyWrapper, error) { calls++; return &wrappingKey{}, nil }
	require.NoError(t, run(t.Context(), []string{"seal"}, bytes.NewReader(p), &out, io.Discard, factory))
	require.Equal(t, 1, calls)
	out.Reset()
	calls = 0
	err := run(t.Context(), []string{"seal"}, bytes.NewReader(append([]byte{' '}, p...)), &out, io.Discard, factory)
	require.ErrorContains(t, err, "size")
	require.Zero(t, calls)
	require.Empty(t, out.Bytes())
}

func TestRunRejectsOtherCommandsBeforeReadingInput(t *testing.T) {
	for _, args := range [][]string{nil, {"open"}, {"Seal"}, {"seal", "--region", "eu-west-1"}, {"seal", "config.json"}, {"--help"}} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			var out bytes.Buffer
			called := false
			err := run(t.Context(), args, failingIO{errors.New("input must not be read")}, &out, io.Discard, func(context.Context, string) (configblob.KeyWrapper, error) {
				called = true
				return &wrappingKey{}, nil
			})
			require.ErrorContains(t, err, "usage: cloudsignctl seal")
			require.False(t, called)
			require.Empty(t, out.Bytes())
		})
	}
}

func TestSealReissue(t *testing.T) {
	for _, args := range [][]string{
		{"seal", "--previous-sequence", "1"},
		{"seal", "--previous-sequence", "1", "--paired"},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			key := &wrappingKey{}
			var sealed bytes.Buffer
			factory := func(context.Context, string) (configblob.KeyWrapper, error) { return key, nil }
			var status bytes.Buffer
			require.NoError(t, run(t.Context(), args, bytes.NewReader(inputConfig(t)), &sealed, &status, factory))
			require.Equal(t, "Sealed sequence 2. Set sequence in your retained config to this value.\n", status.String())
			config, err := configblob.Open(t.Context(), sealed.Bytes(), key)
			require.NoError(t, err)
			require.EqualValues(t, 2, config.Sequence)
			if len(args) == 4 {
				require.Empty(t, config.Pairing.ClientSecret)
			} else {
				require.Equal(t, "secret", config.Pairing.ClientSecret)
			}
		})
	}
	for _, args := range [][]string{
		{"seal", "--paired"}, {"seal", "--previous-sequence", "0"},
		{"seal", "--previous-sequence", "18446744073709551615"},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			var sealed bytes.Buffer
			factory := func(context.Context, string) (configblob.KeyWrapper, error) {
				t.Fatal("invalid reissue initialized KMS")
				return nil, nil
			}
			require.Error(t, run(t.Context(), args, bytes.NewReader(inputConfig(t)), &sealed, io.Discard, factory))
			require.Empty(t, sealed.Bytes())
		})
	}
}

func TestSealDiagnostics(t *testing.T) {
	var out, status bytes.Buffer
	factory := func(context.Context, string) (configblob.KeyWrapper, error) {
		return &wrappingKey{err: errors.New("SDK error with private details")}, nil
	}
	err := sealCommand(t.Context(), []string{"seal"}, bytes.NewReader(inputConfig(t)), &out, &status, factory)
	require.EqualError(t, err, "failed to read, seal or write config")
	require.Empty(t, status.String())
	require.Empty(t, out.Bytes())
	multi := bytes.Replace(inputConfig(t), []byte("12345678-1234-1234-1234-123456789012"), []byte("mrk-0123456789abcdef0123456789abcdef"), 1)
	err = sealCommand(t.Context(), []string{"seal"}, bytes.NewReader(multi), &out, &status, factory)
	require.ErrorContains(t, err, "single-Region")
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, dispatch(t.Context(), []string{"version"}, nil, &out, io.Discard, nil))
	require.Equal(t, "cloudsignctl dev unknown\n", out.String())
	require.Error(t, dispatch(t.Context(), []string{"version", "extra"}, nil, &out, io.Discard, nil))
}
