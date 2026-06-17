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
