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
