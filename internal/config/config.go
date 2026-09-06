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
