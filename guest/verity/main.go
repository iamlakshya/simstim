// Command verity pads a tools image to a 4096-byte multiple and appends (or
// verifies) a raw SHA-256 dm-verity Merkle tree with no verity superblock and
// a 32-zero-byte salt (isolation spec 20.1).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/iamlakshya/simstim/internal/supply"
)

func main() {
	if err := runWithIO(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	return runWithIO(args, os.Stdout)
}

func runWithIO(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verity", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	verify := fs.Bool("verify", false, "verify an existing raw dm-verity tree instead of appending one")
	rootHash := fs.String("root-hash", "", "expected SHA-256 root hash (with -verify)")
	dataBlocks := fs.Uint64("data-blocks", 0, "number of 4096-byte data blocks (with -verify)")
	metaPath := fs.String("meta", "", "write JSON metadata to this file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stdout, "Usage: go run ./guest/verity [flags] <image>\n\nFlags:\n")
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return nil
		}
		return fmt.Errorf("verity: %w\n\nTry: go run ./guest/verity --help", err)
	}
	if fs.NArg() != 1 {
		return errors.New("verity: expected one image path\n\nTry: go run ./guest/verity <tools.erofs>")
	}
	imgPath := fs.Arg(0)

	var info supply.VerityInfo
	var err error
	if *verify {
		info, err = supply.VerifyRawVerity(imgPath, *dataBlocks, *rootHash)
	} else {
		info, err = supply.AppendRawVerity(imgPath)
	}
	if err != nil {
		return ensureTryHint(err, "check the image path, permissions, and verity flags, or run `go run ./guest/verity --help`")
	}
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return fmt.Errorf("verity: encode metadata: %w\n\nTry: inspect the image and retry", err)
	}
	raw = append(raw, '\n')
	if *metaPath != "" {
		if err := os.WriteFile(*metaPath, raw, 0o600); err != nil {
			return fmt.Errorf("verity: write %s: %w\n\nTry: check that the -meta output directory exists and is writable", *metaPath, err)
		}
	}
	if _, err := stdout.Write(raw); err != nil {
		return fmt.Errorf("verity: write stdout: %w\n\nTry: check the output stream or pipe", err)
	}
	return nil
}

func ensureTryHint(err error, fallback string) error {
	if err == nil || strings.Contains(err.Error(), "Try:") {
		return err
	}
	return fmt.Errorf("%w\n\nTry: %s", err, fallback)
}
