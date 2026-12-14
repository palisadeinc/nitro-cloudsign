package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net/url"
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
				"/dev/vsock":             missingDevice("/dev/vsock"),
				"/dev/nitro_enclaves":    missingDevice("/dev/nitro_enclaves"),
				"CPU pool":               func(check *localChecks) { check.cpus = func() (int, error) { return 1, nil } },
				"nitro-cli": func(check *localChecks) {
					check.command = func(_ context.Context, name string, _ ...string) error {
						if name == "nitro-cli" {
							return errors.New("unavailable")
						}
						return nil
					}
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

func missingDevice(path string) func(*localChecks) {
	return func(check *localChecks) {
		check.stat = func(name string) (os.FileInfo, error) {
			if name == path {
				return nil, os.ErrNotExist
			}
			return deviceInfo{}, nil
		}
	}
}

func TestEC2HostSettings(t *testing.T) {
	for _, state := range []string{"pending", "applied"} {
		t.Run(state, func(t *testing.T) {
			query := func(action string, params url.Values, out any) error {
				switch action {
				case "DescribeInstances":
					require.Equal(t, "host", params.Get("InstanceId.1"))
					return xml.Unmarshal([]byte(`<DescribeInstancesResponse><reservationSet><item><instancesSet><item>
 <instanceId>host</instanceId><instanceType>c7g.xlarge</instanceType>
 <enclaveOptions><enabled>true</enabled></enclaveOptions>
 <metadataOptions><httpEndpoint>enabled</httpEndpoint><httpTokens>required</httpTokens>
 <httpPutResponseHopLimit>2</httpPutResponseHopLimit><state>`+state+`</state></metadataOptions>
 </item></instancesSet></item></reservationSet></DescribeInstancesResponse>`), out)
				case "DescribeInstanceTypes":
					require.Equal(t, "c7g.xlarge", params.Get("InstanceType.1"))
					return xml.Unmarshal([]byte(`<DescribeInstanceTypesResponse><instanceTypeSet><item>
 <instanceType>c7g.xlarge</instanceType><nitroEnclavesSupport>supported</nitroEnclavesSupport>
 </item></instanceTypeSet></DescribeInstanceTypesResponse>`), out)
				default:
					return errors.New("unexpected query")
				}
			}
			got, err := ec2HostSettings("host", "c7g.xlarge", query)
			if state == "pending" {
				require.ErrorContains(t, err, "not applied")
				return
			}
			require.NoError(t, err)
			require.Equal(t, hostSettings{instanceType: "c7g.xlarge", endpoint: "enabled", tokens: "required", hopLimit: 2, enclaves: true, typeSupportsEnclaves: true}, got)
		})
	}
}
