package session

import (
	"regexp"
	"time"
)

const (
	StateAlive  = "alive"
	StateClosed = "closed"

	DefaultCols = 220
	DefaultRows = 50
)

// Meta contains strictly sanitized session metadata (never includes passwords/secrets).
type Meta struct {
	ID          string     `json:"id"`
	Proto       string     `json:"proto"`
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	User        string     `json:"user"`
	InitDir     string     `json:"init_dir,omitempty"`
	State       string     `json:"state"`
	StartedAt   time.Time  `json:"started_at"`
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
	CloseReason string     `json:"close_reason,omitempty"`
	Cols        int        `json:"cols,omitempty"`
	Rows        int        `json:"rows,omitempty"`
	BaseOffset  int64      `json:"base_offset,omitempty"`
	NextOffset  int64      `json:"next_offset,omitempty"`
}

type ReadResult struct {
	Data       []byte
	BaseOffset int64
	NextOffset int64
	Truncated  bool
	Alive      bool
}

type ExecResult struct {
	Output     string `json:"output"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Dirty      bool   `json:"dirty"`
	DurationMs int64  `json:"duration_ms"`
}

type FileEntry struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	IsDir   bool      `json:"is_dir"`
	ModTime time.Time `json:"mod_time"`
}

var ansiPattern = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])`)

// StripANSI removes common ANSI CSI/OSC escape sequences and normalizes CRLF.
func StripANSI(s string) string {
	return ansiPattern.ReplaceAllString(s, "")
}
