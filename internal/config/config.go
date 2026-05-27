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
