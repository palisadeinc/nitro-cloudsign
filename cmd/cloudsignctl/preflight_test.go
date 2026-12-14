package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

type deviceInfo struct{ os.FileInfo }

func (deviceInfo) Mode() os.FileMode { return os.ModeDevice | os.ModeCharDevice }

func TestPreflightHostChecks(t *testing.T) {
	for _, kind := range []string{"c6i.xlarge", "c7g.xlarge"} {
		t.Run(kind, func(t *testing.T) {
			good := hostSettings{instanceType: kind, endpoint: "enabled", tokens: "required", hopLimit: 2, enclaves: true, typeSupportsEnclaves: true}
			checks := localChecks{
				stat:     func(string) (os.FileInfo, error) { return deviceInfo{}, nil },
				cpus:     func() (int, error) { return countCPUs("1,3\n") },
				memory:   func() (int, error) { return 1024, nil },
				command:  func(context.Context, string, ...string) error { return nil },
				settings: func(context.Context) (hostSettings, error) { return good, nil },
			}
			var out bytes.Buffer
			require.NoError(t, runPreflight(t.Context(), 2, 1024, checks, &out))
			require.Contains(t, out.String(), kind+" is ready")
			for message, fail := range map[string]func(*localChecks){
				"does not support Nitro": func(check *localChecks) { good.typeSupportsEnclaves = false },
				"disabled":               func(check *localChecks) { good.enclaves = false },
				"HTTP endpoint":          func(check *localChecks) { good.endpoint = "disabled" },
				"tokens":                 func(check *localChecks) { good.tokens = "optional" },
				"hop limit":              func(check *localChecks) { good.hopLimit = 1 },
				"/dev/vsock": func(check *localChecks) {
					check.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
				},
				"huge pages": func(check *localChecks) { check.memory = func() (int, error) { return 512, nil } },
				"Docker Engine": func(check *localChecks) {
					check.command = func(_ context.Context, command string, _ ...string) error {
						if command == "docker" {
							return errors.New("not running")
						}
						return nil
					}
				},
			} {
				t.Run(message, func(t *testing.T) {
					settings := good
					defer func() { good = settings }()
					test := checks
					fail(&test)
					out.Reset()
					require.ErrorContains(t, runPreflight(t.Context(), 2, 1024, test, &out), message)
					require.Empty(t, out.String())
				})
			}
		})
	}
}
