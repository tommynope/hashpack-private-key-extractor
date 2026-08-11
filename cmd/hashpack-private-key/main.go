package main

import (
	"fmt"
	"os"

	"github.com/tommynope/hashpack-private-key-extractor/internal/config"
	"github.com/tommynope/hashpack-private-key-extractor/internal/hashpackprivate"
)

func main() {
	cfg, err := config.ParseFlags(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashpack-private-key: %v\n", err)
		os.Exit(2)
	}

	report, err := hashpackprivate.ExtractFile(cfg.InputPath, cfg.MinWords, cfg.IncludeKeys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashpack-private-key: %v\n", err)
		os.Exit(1)
	}

	if cfg.Mode == config.ModeVerify {
		valid := 0
		for _, record := range report.Records {
			if record.ChecksumOK {
				valid++
			}
		}
		fmt.Printf("scanned=%d found=%d valid=%d\n", report.Scanned, len(report.Records), valid)
		return
	}

	if cfg.OutputPath != "" {
		if err := hashpackprivate.WriteReport(cfg.OutputPath, report); err != nil {
			fmt.Fprintf(os.Stderr, "hashpack-private-key: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("wrote %d records to %s\n", len(report.Records), cfg.OutputPath)
		return
	}

	payload, err := hashpackprivate.Encode(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashpack-private-key: %v\n", err)
		os.Exit(1)
	}
	fmt.Print(string(payload))
}
