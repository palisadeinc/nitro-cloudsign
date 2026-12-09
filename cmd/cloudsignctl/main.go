// Command cloudsignctl seals a strict JSON config from stdin with its seal
// subcommand and writes the envelope to stdout using the admin AWS SDK chain.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/palisadeinc/nitro-cloudsign/v2/configblob"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	ctx, cancel := context.WithTimeout(ctx, time.Minute)

	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, adminWrapper)
	cancel()
	stop()
	if err != nil {
		// SDK/provider error text may contain request data. Keep stderr generic.
		fmt.Fprintln(os.Stderr, "cloudsignctl: use seal with strict config JSON on stdin; failed to validate, seal, or write config")
		os.Exit(1)
	}
}

func adminWrapper(ctx context.Context, region string) (configblob.KeyWrapper, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, err
	}
	return configblob.KMSWrapper{Client: kms.NewFromConfig(cfg)}, nil
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer, newWrapper func(context.Context, string) (configblob.KeyWrapper, error)) error {
	if len(args) != 1 || args[0] != "seal" {
		return errors.New("usage: cloudsignctl seal < config.json > config.blob")
	}
	plaintext, err := io.ReadAll(io.LimitReader(input, configblob.MaxConfigSize+1))
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	defer clear(plaintext)
	c, err := configblob.DecodeConfig(plaintext)
	if err != nil {
		return err
	}
	// DecodeConfig has already required a full KMS ARN. No region flag or host
	// input can disagree with the sealed config.
	region := strings.Split(c.KeyARN, ":")[3]
	wrapper, err := newWrapper(ctx, region)
	if err != nil {
		return fmt.Errorf("load admin credentials: %w", err)
	}
	blob, err := configblob.Seal(ctx, c, wrapper)
	if err != nil {
		return err
	}
	n, err := output.Write(blob)
	if err != nil {
		return fmt.Errorf("write blob: %w", err)
	}
	if n != len(blob) {
		return io.ErrShortWrite
	}
	return nil
}
