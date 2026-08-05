package hashpackprivate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Record describes one candidate recovered from a wallet backup.
type Record struct {
	Line        int      `json:"line"`
	Kind        string   `json:"kind"`
	Words       int      `json:"words,omitempty"`
	ChecksumOK  bool     `json:"checksum_ok"`
	Fingerprint string   `json:"fingerprint"`
	KeyMaterial string   `json:"key_material,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// Report is the aggregate result of a scan.
type Report struct {
	Source  string   `json:"source"`
	Scanned int      `json:"scanned"`
	Records []Record `json:"records"`
}

var (
