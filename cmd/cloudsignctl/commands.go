package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/palisadeinc/nitro-cloudsign/v2/internal/keypolicy"
)

// Release builds set both values with the Go linker's -X flag.
var (
	version = "dev"
	commit  = "unknown"
)

func dispatch(ctx context.Context, args []string, input io.Reader, output, status io.Writer, lookup deviceLookup) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		_, err := fmt.Fprintf(output, "cloudsignctl %s %s\n", version, commit)
		return err
	case len(args) > 0 && args[0] == "seal":
		return sealCommand(ctx, args, input, output, status, adminWrapper)
	case len(args) == 2 && args[0] == "policy" && args[1] == "render":
		return renderPolicy(input, output, status)
	case len(args) >= 2 && args[0] == "policy" && args[1] == "check":
		return policyCheckCommand(ctx, args[2:], input, output, status)
	case len(args) >= 2 && args[0] == "device" && args[1] == "verify":
		return deviceVerifyCommand(ctx, args[2:], input, output, status, lookup)
	case len(args) > 0 && args[0] == "preflight":
		return hostPreflight(ctx, args[1:], output)
	default:
		return errors.New("usage: cloudsignctl seal | preflight | policy render | policy check | device verify | version")
	}
}

func sealCommand(ctx context.Context, args []string, input io.Reader, output, status io.Writer, newWrapper wrapperFactory) error {
	if err := run(ctx, args, input, output, status, newWrapper); err != nil {
		// SDK/provider and IO errors may include sensitive data. Show only
		// local input errors whose text is produced by this command.
		var safe sealInputError
		if errors.As(err, &safe) {
			return safe
		}
		return errors.New("failed to read, seal or write config")
	}
	return nil
}

type sealInputError struct{ message string }

func (err sealInputError) Error() string { return err.message }

func renderWithWarning(in keypolicy.Inputs, status io.Writer) ([]byte, error) {
	document, err := keypolicy.Render(in)
	if err == nil && strings.EqualFold(in.Administrator, in.Provisioner) {
		_, err = fmt.Fprintln(status, "Warning: the key administrator and provisioner are the same principal. Sealing and key administration are not separately attributable or revocable.")
	}
	return document, err
}

func renderPolicy(input io.Reader, output, status io.Writer) error {
	var params keypolicy.Inputs
	if err := readJSON(input, &params, 32<<10); err != nil {
		return errors.New("policy render requires policy inputs as JSON on stdin")
	}
	document, err := renderWithWarning(params, status)
	if err != nil {
		return err
	}
	n, err := output.Write(document)
	if err != nil {
		return err
	}
	if n != len(document) {
		return io.ErrShortWrite
	}
	return nil
}

func readJSON(input io.Reader, target any, limit int64) error {
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errors.New("could not read JSON within the size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected bytes after JSON input")
	}
	return nil
}
