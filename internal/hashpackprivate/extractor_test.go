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
		t.Fatalf("expected 2 records, got %d", len(report.Records))
	}

	mnemonic := report.Records[0]
	if mnemonic.Kind != "mnemonic" || mnemonic.Words != 12 || !mnemonic.ChecksumOK {
		t.Fatalf("unexpected mnemonic record: %+v", mnemonic)
	}
	if mnemonic.KeyMaterial == "" {
		t.Fatal("expected key material to be included")
	}

	keyRecord := report.Records[1]
	if keyRecord.Kind != "key-256" || keyRecord.KeyMaterial != key {
		t.Fatalf("unexpected key record: %+v", keyRecord)
	}

	wantSum := sha256.Sum256([]byte(key))
	wantFingerprint := hex.EncodeToString(wantSum[:8])
	if keyRecord.Fingerprint != wantFingerprint {
		t.Fatalf("fingerprint mismatch: got %s want %s", keyRecord.Fingerprint, wantFingerprint)
	}
}

func TestExtractHonorsMinimumWordsAndRedaction(t *testing.T) {
	backup := "short phrase alpha bravo charlie delta echo foxtrot golf hotel india juliet\n"
	report := Extract("backup.txt", backup, 12, false)
	if len(report.Records) != 1 {
		t.Fatalf("expected one record, got %d", len(report.Records))
	}
	if report.Records[0].KeyMaterial != "" {
		t.Fatal("key material should be omitted when includeKeys is false")
	}
}
