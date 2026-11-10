package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// Mode selects the extraction strategy used by the scanner.
type Mode string

const (
	ModeScan   Mode = "scan"
	ModeVerify Mode = "verify"
)

// Config is the resolved runtime configuration for the extractor.
type Config struct {
	InputPath   string
	OutputPath  string
	Mode        Mode
	MinWords    int
	Batch       bool
	IncludeKeys bool
}

// Default returns the baseline configuration.
func Default() Config {
	return Config{
		Mode:        ModeScan,
		MinWords:    12,
		Batch:       true,
		IncludeKeys: true,
	}
}

// ParseFlags reads command line arguments into a Config.
func ParseFlags(args []string, stderr io.Writer) (Config, error) {
	cfg := Default()
	fs := flag.NewFlagSet("hashpack-private-key", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&cfg.InputPath, "input", "", "path to a wallet backup or key file")
	fs.StringVar(&cfg.OutputPath, "output", "", "optional path for the JSON report")
	fs.IntVar(&cfg.MinWords, "min-words", 12, "minimum mnemonic word count to accept")
	fs.BoolVar(&cfg.Batch, "batch", true, "scan every line of the input file")
	fs.BoolVar(&cfg.IncludeKeys, "include-keys", true, "include recovered key material in the report")
	mode := fs.String("mode", string(ModeScan), "scan or verify")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	switch Mode(strings.ToLower(*mode)) {
	case ModeScan:
		cfg.Mode = ModeScan
	case ModeVerify:
		cfg.Mode = ModeVerify
	default:
		return Config{}, fmt.Errorf("unsupported mode %q", *mode)
	}

	if cfg.MinWords < 12 || cfg.MinWords > 24 {
		return Config{}, errors.New("min-words must be between 12 and 24")
	}
	if cfg.InputPath == "" {
		cfg.InputPath = os.Getenv("HASHPACK_INPUT")
	}
	if cfg.InputPath == "" {
		return Config{}, errors.New("an input path is required")
	}
	return cfg, nil
}
