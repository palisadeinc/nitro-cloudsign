package main

import (
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

type hostSettings struct {
	instanceType, endpoint, tokens string
	hopLimit                       int
	enclaves, typeSupportsEnclaves bool
}

type localChecks struct {
	stat     func(string) (os.FileInfo, error)
	cpus     func() (int, error)
	memory   func() (int, error)
	command  func(context.Context, string, ...string) error
	settings func(context.Context) (hostSettings, error)
}

func runPreflight(ctx context.Context, cpus, memory int, check localChecks, output io.Writer) error {
	settings, err := check.settings(ctx)
	if err != nil {
		return err
	}
	switch {
	case !settings.typeSupportsEnclaves:
		return fmt.Errorf("EC2 instance type %s does not support Nitro Enclaves", settings.instanceType)
	case !settings.enclaves:
		return errors.New("enclave support is disabled for this instance")
	case settings.endpoint != "enabled":
		return errors.New("the instance metadata HTTP endpoint must be enabled")
	case settings.tokens != "required":
		return errors.New("the instance must require IMDSv2 tokens")
	case settings.hopLimit != 2:
		return errors.New("the instance metadata response hop limit must be 2")
	}
	for _, name := range []string{"/dev/vsock", "/dev/nitro_enclaves"} {
		info, err := check.stat(name)
		if err != nil || info.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice|os.ModeCharDevice {
			return fmt.Errorf("%s is missing or is not a character device", name)
		}
	}
	configuredCPUs, err := check.cpus()
	if err != nil || configuredCPUs != cpus {
		return fmt.Errorf("the Nitro allocator CPU pool must reserve %d vCPUs for one enclave", cpus)
	}
	freeMemory, err := check.memory()
	if err != nil || freeMemory < memory {
		return fmt.Errorf("the Nitro allocator needs at least %d MiB of free huge pages", memory)
	}
	if err := check.command(ctx, "nitro-cli", "describe-enclaves"); err != nil {
		return errors.New("nitro-cli cannot inspect enclaves. Check installation and the Nitro device permissions")
	}
	if err := check.command(ctx, "docker", "version", "--format", "{{.Server.Version}}"); err != nil {
		return errors.New("cannot reach Docker Engine. Check installation, service state and socket permissions")
	}
	_, err = fmt.Fprintf(output, "%s is ready for one %d-vCPU, %d-MiB enclave.\n", settings.instanceType, cpus, memory)
	return err
}

func hostPreflight(ctx context.Context, args []string, output io.Writer) error {
	flags := flag.NewFlagSet("preflight", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cpus := flags.Int("cpus", 2, "Nitro enclave vCPUs")
	memory := flags.Int("memory-mib", 1024, "Nitro enclave memory in MiB")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *cpus <= 0 || *memory <= 0 {
		return errors.New("usage: cloudsignctl preflight [--cpus N] [--memory-mib MIB]")
	}
	if runtime.GOOS != "linux" {
		return errors.New("run preflight on the Linux EC2 host")
	}
	return runPreflight(ctx, *cpus, *memory, localChecks{
		stat: os.Stat,
		cpus: cpuReservation, memory: freeHugePages,
		command: func(ctx context.Context, name string, args ...string) error {
			return exec.CommandContext(ctx, name, args...).Run()
		},
		settings: readHostSettings,
	}, output)
}

func cpuReservation() (int, error) {
	data, err := os.ReadFile("/sys/module/nitro_enclaves/parameters/ne_cpus")
	if err != nil {
		return 0, err
	}
	return countCPUs(string(data))
}

func countCPUs(pool string) (int, error) {
	var count int
	for _, span := range strings.Split(strings.TrimSpace(pool), ",") {
		first, last, isRange := strings.Cut(span, "-")
		low, err := strconv.ParseUint(first, 10, 16)
		if err != nil {
			return 0, err
		}
		high := low
		if isRange {
			high, err = strconv.ParseUint(last, 10, 16)
			if err != nil || high < low {
				return 0, errors.New("invalid Nitro CPU pool")
			}
		}
		count += int(high - low + 1)
	}
	return count, nil
}

func freeHugePages() (int, error) {
	const root = "/sys/kernel/mm/hugepages"
	dirs, err := filepath.Glob(root + "/hugepages-*kB")
	if err != nil || len(dirs) == 0 {
		return 0, errors.New("no Linux huge page pools found")
	}
	var totalKiB int
	for _, dir := range dirs {
		pageSize, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(dir), "hugepages-"), "kB"))
		if err != nil {
			return 0, err
		}
		contents, err := os.ReadFile(filepath.Join(dir, "free_hugepages"))
		if err != nil {
			return 0, err
		}
		pages, err := strconv.Atoi(strings.TrimSpace(string(contents)))
		if err != nil {
			return 0, err
		}
		contents, err = os.ReadFile(filepath.Join(dir, "resv_hugepages"))
		if err != nil {
			return 0, err
		}
		reserved, err := strconv.Atoi(strings.TrimSpace(string(contents)))
		if err != nil {
			return 0, err
		}
		totalKiB += pageSize * max(0, pages-reserved)
	}
	return totalKiB / 1024, nil
}

func readHostSettings(ctx context.Context) (hostSettings, error) {
	local := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	}}
	metadata := imds.New(imds.Options{
		HTTPClient: local, ClientEnableState: imds.ClientEnabled, EnableFallback: aws.FalseTernary,
		Endpoint: "http://169.254.169.254",
	})
	identity, err := metadata.GetInstanceIdentityDocument(ctx, nil)
	if err != nil {
		return hostSettings{}, errors.New("cannot read EC2 instance identity via IMDSv2. Enable the metadata HTTP endpoint and check the instance role")
	}
	region := identity.Region
	if strings.ContainsAny(region, "/.:@") || region == "" {
		return hostSettings{}, errors.New("invalid EC2 region in the instance identity document")
	}
	cfg := aws.Config{
		HTTPClient: http.DefaultClient,
		Credentials: aws.NewCredentialsCache(ec2rolecreds.New(func(opt *ec2rolecreds.Options) {
			opt.Client = metadata
		})),
	}
	endpoint := "ec2." + region + ".amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		endpoint += ".cn"
	}
	query := func(action string, params url.Values, output any) error {
		params.Set("Action", action)
		params.Set("Version", "2016-11-15")
		data, err := signedAWS(ctx, cfg, "ec2", region, endpoint, "application/x-www-form-urlencoded", "", []byte(params.Encode()))
		if err != nil {
			return fmt.Errorf("%s failed using the EC2 instance role: %w", action, err)
		}
		if err := xml.Unmarshal(data, output); err != nil {
			return fmt.Errorf("cannot decode %s response", action)
		}
		return nil
	}
	return ec2HostSettings(identity.InstanceID, identity.InstanceType, query)
}

func ec2HostSettings(id, kind string, query func(string, url.Values, any) error) (hostSettings, error) {
	var instance struct {
		Instances []struct {
			ID       string `xml:"instanceId"`
			Type     string `xml:"instanceType"`
			Enclaves bool   `xml:"enclaveOptions>enabled"`
			Endpoint string `xml:"metadataOptions>httpEndpoint"`
			Tokens   string `xml:"metadataOptions>httpTokens"`
			HopLimit int    `xml:"metadataOptions>httpPutResponseHopLimit"`
			State    string `xml:"metadataOptions>state"`
		} `xml:"reservationSet>item>instancesSet>item"`
	}
	if err := query("DescribeInstances", url.Values{"InstanceId.1": {id}}, &instance); err != nil {
		return hostSettings{}, err
	}
	if len(instance.Instances) != 1 || instance.Instances[0].ID != id ||
		instance.Instances[0].Type == "" || instance.Instances[0].Type != kind {
		return hostSettings{}, errors.New("DescribeInstances did not confirm the host instance ID and type")
	}
	actual := instance.Instances[0]
	if actual.State != "applied" {
		return hostSettings{}, errors.New("the instance metadata options are not applied")
	}
	var instanceType struct {
		Types []struct {
			Name     string `xml:"instanceType"`
			Enclaves string `xml:"nitroEnclavesSupport"`
		} `xml:"instanceTypeSet>item"`
	}
	if err := query("DescribeInstanceTypes", url.Values{"InstanceType.1": {actual.Type}}, &instanceType); err != nil {
		return hostSettings{}, err
	}
	if len(instanceType.Types) != 1 || instanceType.Types[0].Name != actual.Type {
		return hostSettings{}, errors.New("DescribeInstanceTypes did not confirm the instance type")
	}
	return hostSettings{instanceType: actual.Type, endpoint: actual.Endpoint, tokens: actual.Tokens,
		hopLimit: actual.HopLimit, enclaves: actual.Enclaves, typeSupportsEnclaves: instanceType.Types[0].Enclaves == "supported"}, nil
}
