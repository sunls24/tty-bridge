package session

import (
	"context"
	"io"
	"regexp"
	"time"

	"github.com/sunls24/tty-bridge/internal/ringbuf"
)

const (
	StateAlive  = "alive"
	StateClosed = "closed"

	CapTerminal = "terminal"
	CapFile     = "file"

	DefaultCols = 220
	DefaultRows = 50
)

// Entry is the common lifecycle interface for all session backends.
type Entry interface {
	Meta() Meta
	Close(reason string)
}

// TerminalSession is implemented by interactive PTY backends (SSH, Guacamole, etc.).
type TerminalSession interface {
	Entry
	Write(data []byte) (int, int64, error)
	Resize(cols, rows int) error
	SubscribeResize() (chan [2]int, func())
	Subscribe(tail int) ([]byte, int64, int64, *ringbuf.Subscription)
	ReadWait(ctx context.Context, offset int64, tail int, fromLive bool, waitQuiet time.Duration, waitFor *regexp.Regexp) ReadResult
	Exec(ctx context.Context, command string, timeout time.Duration) (ExecResult, error)
}

// FileSession is implemented by file-transfer backends (SFTP, Guacamole filesystem, etc.).
type FileSession interface {
	Entry
	List(dir string) (string, []FileEntry, error)
	Upload(ctx context.Context, remotePath string, r io.Reader) (int64, error)
	OpenRead(ctx context.Context, remotePath string) (io.ReadCloser, FileEntry, error)
}

// Meta contains strictly sanitized session metadata (never includes passwords/secrets).
type Meta struct {
	ID           string     `json:"id"`
	Proto        string     `json:"proto"`
	Title        string     `json:"title,omitempty"`
	Capabilities []string   `json:"capabilities,omitempty"`
	Host         string     `json:"host"`
	Port         int        `json:"port"`
	User         string     `json:"user"`
	InitDir      string     `json:"init_dir,omitempty"`
	State        string     `json:"state"`
	StartedAt    time.Time  `json:"started_at"`
	ClosedAt     *time.Time `json:"closed_at,omitempty"`
	CloseReason  string     `json:"close_reason,omitempty"`
	Cols         int        `json:"cols,omitempty"`
	Rows         int        `json:"rows,omitempty"`
	BaseOffset   int64      `json:"base_offset,omitempty"`
	NextOffset   int64      `json:"next_offset,omitempty"`
}

func (m Meta) HasCapability(capName string) bool {
	for _, c := range m.Capabilities {
		if c == capName {
			return true
		}
	}
	return false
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

// StreamReadCloser copies rc into w with context cancellation support and closes rc on exit.
func StreamReadCloser(ctx context.Context, rc io.ReadCloser, w io.Writer) (int64, error) {
	defer rc.Close()
	stop := context.AfterFunc(ctx, func() { _ = rc.Close() })
	defer stop()
	return io.Copy(w, &ctxReader{ctx: ctx, r: rc})
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
