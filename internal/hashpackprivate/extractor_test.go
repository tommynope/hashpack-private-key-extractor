package hashpackprivate

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestExtractFindsMnemonicAndKey(t *testing.T) {
	key := strings.Repeat("ab", 32)
	backup := "wallet backup\n" +
		"alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima\n" +
		"raw key " + key + "\n"

	report := Extract("backup.txt", backup, 12, true)
	if report.Scanned != 3 {
		t.Fatalf("expected 3 scanned lines, got %d", report.Scanned)
	}
	if len(report.Records) != 2 {
