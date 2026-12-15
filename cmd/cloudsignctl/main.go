// Command cloudsignctl prepares and verifies CloudSign Nitro deployments.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/palisadeinc/nitro-cloudsign/v2/configblob"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)

	err := dispatch(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, lookupDeviceEvents)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "cloudsignctl:", err)
		os.Exit(1)
	}
}

type wrapperFactory func(context.Context, string) (configblob.KeyWrapper, error)

func adminWrapper(ctx context.Context, region string) (configblob.KeyWrapper, error) {
	cfg, err := loadAdminConfig(ctx, region)
	if err != nil {
		return nil, err
	}
	return configblob.KMSWrapper{Client: kms.NewFromConfig(cfg)}, nil
}

func run(ctx context.Context, args []string, input io.Reader, output, status io.Writer, newWrapper wrapperFactory) error {
	const usage = "usage: cloudsignctl seal [--previous-sequence N] [--paired] < config.json > config.blob"
	if len(args) == 0 || args[0] != "seal" {
		return sealInputError{usage}
	}
	flags := flag.NewFlagSet("seal", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	previous := flags.String("previous-sequence", "", "sequence of the last issued blob")
	paired := flags.Bool("paired", false, "clear the pairing secret after approval")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return sealInputError{usage}
	}
	var reissue bool
	flags.Visit(func(value *flag.Flag) {
		if value.Name == "previous-sequence" {
			reissue = true
		}
	})
	if *paired && !reissue {
		return sealInputError{"--paired requires --previous-sequence"}
	}
	var sequence uint64
	if reissue {
		var err error
		sequence, err = strconv.ParseUint(*previous, 10, 64)
		if err != nil || sequence == math.MaxUint64 {
			return sealInputError{"--previous-sequence must allow incrementing the sequence by one"}
		}
	}
	plaintext, err := io.ReadAll(io.LimitReader(input, configblob.MaxConfigSize+1))
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	defer clear(plaintext)
	c, err := configblob.DecodeConfig(plaintext)
	if err != nil {
		return sealInputError{err.Error()}
	}
	if reissue {
		if c.Sequence != sequence {
			return sealInputError{"config sequence differs from --previous-sequence"}
		}
		c.Sequence++
	}
	if *paired {
		c.Pairing.ClientSecret = ""
	}
	location, err := parseKeyARN(c.KeyARN)
	if err != nil {
		return sealInputError{err.Error()}
	}
	wrapper, err := newWrapper(ctx, location.region)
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
	_, err = fmt.Fprintf(status, "Sealed sequence %d. Set sequence in your retained config to this value.\n", c.Sequence)
	return err
}
