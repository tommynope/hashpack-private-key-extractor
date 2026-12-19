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
	mnemonicPattern = regexp.MustCompile(`(?i)\b(?:[a-z]{3,12}\s+){11,23}[a-z]{3,12}\b`)
	keyPattern      = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{64}|[0-9a-f]{128}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`)
)

// Extract scans backup text and returns normalized candidate records.
func Extract(source, text string, minWords int, includeKeys bool) Report {
	report := Report{Source: source, Records: []Record{}}
	if minWords <= 0 {
		minWords = 12
	}

	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for index, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		report.Scanned++

		for _, match := range mnemonicPattern.FindAllString(line, -1) {
			words := strings.Fields(strings.ToLower(match))
			if len(words) < minWords || len(words) > 24 {
				continue
			}
			ok, note := validateMnemonic(words)
			record := Record{
				Line:        index + 1,
				Kind:        "mnemonic",
				Words:       len(words),
				ChecksumOK:  ok,
				Fingerprint: fingerprint(strings.Join(words, " ")),
				Notes:       []string{note},
			}
			if includeKeys {
				record.KeyMaterial = strings.Join(words, " ")
			}
			report.Records = append(report.Records, record)
		}

		for _, match := range keyPattern.FindAllString(strings.ToLower(line), -1) {
			record := Record{
				Line:        index + 1,
				Kind:        classifyKey(match),
				ChecksumOK:  true,
				Fingerprint: fingerprint(match),
			}
			if includeKeys {
				record.KeyMaterial = match
			}
			report.Records = append(report.Records, record)
		}
	}

	sort.SliceStable(report.Records, func(i, j int) bool {
		if report.Records[i].Line == report.Records[j].Line {
			return report.Records[i].Kind < report.Records[j].Kind
		}
		return report.Records[i].Line < report.Records[j].Line
	})
	return report
}

// ExtractFile reads a backup file from disk and scans it.
func ExtractFile(path string, minWords int, includeKeys bool) (Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Report{}, fmt.Errorf("read input: %w", err)
	}
	return Extract(path, string(data), minWords, includeKeys), nil
}

// Encode renders a report as indented JSON.
func Encode(report Report) ([]byte, error) {
	payload, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

// WriteReport stores the JSON report at the requested path.
func WriteReport(path string, report Report) error {
	if path == "" {
		return errors.New("output path is empty")
	}
	payload, err := Encode(report)
	if err != nil {
		return err
	}
	return os.WriteFile(path, payload, 0o600)
}

func validateMnemonic(words []string) (bool, string) {
	if len(words)%3 != 0 {
		return false, "word count is not a multiple of three"
	}
	for _, word := range words {
		if len(word) < 3 {
			return false, "word shorter than three characters"
		}
		for _, r := range word {
			if r < 'a' || r > 'z' {
				return false, "word contains non-lowercase characters"
			}
		}
	}
	return true, "format checks passed"
}

func classifyKey(value string) string {
	switch len(value) {
	case 64:
		return "key-256"
	case 128:
		return "key-512"
	default:
		return "key-uuid"
	}
}

func fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}
