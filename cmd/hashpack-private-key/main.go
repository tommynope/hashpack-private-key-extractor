package main

import (
	"fmt"
	"os"

	"github.com/tommynope/hashpack-private-key-extractor/internal/config"
	"github.com/tommynope/hashpack-private-key-extractor/internal/hashpackprivate"
)

func main() {
	cfg, err := config.ParseFlags(os.Args[1:], os.Stderr)
