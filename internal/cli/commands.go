package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/sunls24/tty-bridge/internal/config"
	"github.com/sunls24/tty-bridge/internal/hub"
	"github.com/sunls24/tty-bridge/internal/parser"
)

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func Run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return 0
	}

	sub := args[0]
	rest := args[1:]

	var err error
	var exitCode int

	switch sub {
	case "hub":
		err = cmdHub(rest)
	case "ls":
		err = cmdLS(rest)
	case "send":
		err = cmdSend(rest)
	case "read":
		err = cmdRead(rest)
	case "watch":
		err = cmdWatch(rest)
	case "exec":
		exitCode, err = cmdExec(rest)
	case "put":
		err = cmdPut(rest)
	case "get":
		err = cmdGet(rest)
	case "sftp-ls":
		err = cmdSFTPLS(rest)
	case "mode":
		err = cmdMode(rest)
	case "close":
		err = cmdClose(rest)
	case "web":
		err = cmdWeb(rest)
	case "token":
		err = cmdToken()
	case "service":
		err = cmdService(rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", sub)
		printUsage()
		return 2
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if exitCode == 0 {
			return 1
		}
	}
	return exitCode
}

func printUsage() {
	fmt.Print(`tty-bridge - 通用堡垒机终端与文件桥接工具

终端:
  ls [--json]                  列出所有会话
  exec <id> <cmd>              执行命令并返回输出与退出码
  watch [-i] <id>              实时查看（-i 交互，Ctrl+] 脱离）
  send <id> [text|--ctrl-c]    发送输入或控制符
  read <id> [options]          按偏移/尾部或等待条件读取
  web                          打开离线 Web 控制台

文件:
  sftp-ls <id> [dir]           列出远端目录
  put <id> <local> <remote>    流式上传文件
  get <id> <remote> <local>    流式下载文件

管理:
  hub [--listen cidr:port]     启动 Hub 服务端
  service <install|uninstall>  安装或卸载 macOS launchd 常驻服务
  token                        输出本机 Hub Token
  mode [bridge|passthrough]    切换原版客户端/网页透传模式
  close [-a] <id...>           关闭指定或全部会话
`)
}

// parseSessionArgs parses flags that may appear either before OR immediately after <id>,
// stopping before any trailing command arguments so remote command flags (e.g. "ls -la")
// are never consumed by the CLI flag parser.
func parseSessionArgs(fs *flag.FlagSet, args []string) (id string, rest []string, err error) {
	if len(args) == 0 {
		return "", nil, fmt.Errorf("missing session id")
	}
	if strings.HasPrefix(args[0], "-") {
		if err := fs.Parse(args); err != nil {
			return "", nil, err
		}
		rem := fs.Args()
		if len(rem) == 0 {
			return "", nil, fmt.Errorf("missing session id")
		}
		id = rem[0]
		rest = rem[1:]
		// Also accept additional flags placed right after <id>.
		if len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			if err := fs.Parse(rest); err != nil {
				return "", nil, err
			}
			rest = fs.Args()
		}
		return id, rest, nil
	}

	id = args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return "", nil, err
	}
	return id, fs.Args(), nil
}

func makeClient() (*Client, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	addr, tok := cfg.EffectiveClient()
	return NewClient(addr, tok), nil
}

func cmdHub(args []string) error {
	fs := flag.NewFlagSet("hub", flag.ContinueOnError)
	var port int
	var listens stringSlice
	fs.IntVar(&port, "port", 0, "default hub listen port (default 17654)")
	fs.Var(&listens, "listen", "extra private bind address (ip:port or cidr:port, repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadOrInitHub()
	if err != nil {
		return err
	}
	if port > 0 {
		cfg.Hub.Port = port
	}
	allSpecs := append([]string(nil), cfg.Hub.Listen...)
	allSpecs = append(allSpecs, listens...)

	addrs, allowedHosts, err := hub.ResolveListenAddrs(allSpecs, cfg.Hub.Port)
	if err != nil {
		return err
	}

	srv := hub.NewServer(cfg, allowedHosts)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("tty-bridge hub listening on: %s\n", strings.Join(addrs, ", "))
	if len(allSpecs) > 0 {
		fmt.Printf("dynamic listen specs: %s\n", strings.Join(allSpecs, ", "))
	}
	fmt.Println("hub token: run 'tty-bridge token' to display (stored in ~/.tty-bridge/config.json)")

	return srv.Serve(ctx, allSpecs, cfg.Hub.Port)
}

func cmdToken() error {
	cfg, err := config.LoadOrInitHub()
	if err != nil {
		return err
	}
	fmt.Println(cfg.Hub.Token)
	return nil
}

func cmdLS(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	c, err := makeClient()
	if err != nil {
		return err
	}
	sessions, err := c.ListSessions(context.Background())
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(sessions)
	}
	if len(sessions) == 0 {
		fmt.Println("当前没有会话")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tTARGET\tUPTIME\tINFO")
	for _, s := range sessions {
		info := fmt.Sprintf("%dx%d", s.Cols, s.Rows)
		if s.HasCapability("terminal") && s.HasCapability("file") {
			info = fmt.Sprintf("%dx%d+file", s.Cols, s.Rows)
		} else if s.Proto == parser.ProtoSFTP || (s.HasCapability("file") && !s.HasCapability("terminal")) {
			info = truncateLeft(s.InitDir, 24)
		}
		if s.ClosedAt != nil && s.CloseReason != "" {
			info = truncateRight(s.CloseReason, 28)
		}
		target := fmt.Sprintf("%s:%d", s.Host, s.Port)
		if s.Title != "" && s.Title != target {
			target = s.Title
		}
		uptime := time.Since(s.StartedAt).Truncate(time.Second).String()
		if s.ClosedAt != nil {
			uptime = s.ClosedAt.Sub(s.StartedAt).Truncate(time.Second).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			s.ID, s.State, target, uptime, info)
	}
	return tw.Flush()
}

func truncateLeft(s string, max int) string {
	r := []rune(s)
	if len(r) <= max || max <= 3 {
		return s
	}
	return "..." + string(r[len(r)-(max-3):])
}

func truncateRight(s string, max int) string {
	r := []rune(s)
	if len(r) <= max || max <= 3 {
		return s
	}
	return string(r[:max-3]) + "..."
}

func cmdSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	var ctrlC, ctrlD, noNL, fromStdin, rawMode bool
	fs.BoolVar(&ctrlC, "ctrl-c", false, "send Ctrl+C (0x03)")
	fs.BoolVar(&ctrlD, "ctrl-d", false, "send Ctrl+D (0x04)")
	fs.BoolVar(&noNL, "no-newline", false, "do not append newline")
	fs.BoolVar(&rawMode, "raw", false, "alias for --no-newline")
	fs.BoolVar(&fromStdin, "stdin", false, "read bytes from stdin")

	id, rem, err := parseSessionArgs(fs, args)
	if err != nil {
		return fmt.Errorf("usage: tty-bridge send <id> [--ctrl-c|--ctrl-d|--raw|--no-newline|--stdin] [text...]")
	}

	var payload []byte
	switch {
	case ctrlC:
		payload = []byte{0x03}
	case ctrlD:
		payload = []byte{0x04}
	case fromStdin:
		payload, err = io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
	default:
		if len(rem) == 0 {
			return fmt.Errorf("missing input text (or use --ctrl-c / --stdin)")
		}
		text := strings.Join(rem, " ")
		if !noNL && !rawMode {
			text += "\n"
		}
		payload = []byte(text)
	}

	c, err := makeClient()
	if err != nil {
		return err
	}
	n, next, err := c.Send(context.Background(), id, payload)
	if err != nil {
		return err
	}
	fmt.Printf("written=%d next_offset=%d\n", n, next)
	return nil
}

func cmdRead(args []string) error {
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	var offset int64
	var tail, quietMs, timeoutMs int
	var waitFor string
	var stripANSI, asJSON bool
	fs.Int64Var(&offset, "offset", 0, "byte offset to read from")
	fs.IntVar(&tail, "tail", 0, "return last N bytes")
	fs.IntVar(&quietMs, "wait-quiet", 0, "wait until output stays quiet for MS milliseconds")
	fs.StringVar(&waitFor, "wait-for", "", "wait until output matches Go regex")
	fs.IntVar(&timeoutMs, "timeout", 15000, "wait timeout in milliseconds")
	fs.BoolVar(&stripANSI, "strip-ansi", false, "strip ANSI escape sequences")
	fs.BoolVar(&asJSON, "json", false, "output structured JSON")

	id, _, err := parseSessionArgs(fs, args)
	if err != nil {
		return fmt.Errorf("usage: tty-bridge read <id> [--offset N] [--tail N] [--wait-quiet MS] [--wait-for REGEX] [--strip-ansi] [--json]")
	}

	var hasOffset, hasTail bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "offset":
			hasOffset = true
		case "tail":
			hasTail = true
		}
	})

	c, err := makeClient()
	if err != nil {
		return err
	}

	fromLive := false
	if !hasOffset && !hasTail {
		if quietMs > 0 || waitFor != "" {
			// Wait-mode without explicit origin reads live incremental output only.
			fromLive = true
		} else {
			tail = 8192
		}
	}

	resp, err := c.Read(context.Background(), id, ReadParams{
		Offset:      offset,
		HasOffset:   hasOffset,
		Tail:        tail,
		FromLive:    fromLive,
		WaitQuietMs: quietMs,
		WaitFor:     waitFor,
		TimeoutMs:   timeoutMs,
		StripANSI:   stripANSI,
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"alive":       resp.Alive,
			"base_offset": resp.BaseOffset,
			"next_offset": resp.NextOffset,
			"truncated":   resp.Truncated,
			"data":        string(resp.Data),
		})
	}
	if resp.Truncated {
		fmt.Fprintf(os.Stderr, "[tty-bridge] notice: requested offset was overwritten or capped; base_offset=%d\n", resp.BaseOffset)
	}
	_, _ = os.Stdout.Write(resp.Data)
	fmt.Fprintf(os.Stderr, "\n[alive=%v next_offset=%d]\n", resp.Alive, resp.NextOffset)
	return nil
}

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	var tail int
	var interactive bool
	fs.IntVar(&tail, "tail", 0, "start from last N bytes")
	fs.BoolVar(&interactive, "i", false, "enable interactive keyboard input (Ctrl+] to detach)")

	id, _, err := parseSessionArgs(fs, args)
	if err != nil {
		return fmt.Errorf("usage: tty-bridge watch [-i] <id> [--tail N]")
	}
	c, err := makeClient()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return c.StreamWS(ctx, id, tail, interactive, os.Stdout)
}

func cmdExec(args []string) (int, error) {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	var timeout time.Duration
	var asJSON bool
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "command timeout")
	fs.BoolVar(&asJSON, "json", false, "output structured JSON")

	id, rem, err := parseSessionArgs(fs, args)
	if err != nil || len(rem) == 0 {
		return 2, fmt.Errorf("usage: tty-bridge exec <id> [--timeout 30s] [--json] <command>")
	}
	command := strings.Join(rem, " ")

	c, err := makeClient()
	if err != nil {
		return 1, err
	}
	res, err := c.Exec(context.Background(), id, command, timeout)
	if err != nil {
		return 1, err
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if res.TimedOut {
			return 124, nil
		}
		return res.ExitCode, nil
	}
	if res.Output != "" {
		fmt.Println(res.Output)
	}
	if res.TimedOut {
		fmt.Fprintf(os.Stderr, "[tty-bridge] exec timed out after %dms (terminal state may be dirty; use 'tty-bridge send %s --ctrl-c' to recover)\n", res.DurationMs, id)
		return 124, nil
	}
	if res.Dirty {
		fmt.Fprintf(os.Stderr, "[tty-bridge] session closed before completion\n")
		return 1, nil
	}
	return res.ExitCode, nil
}

func cmdPut(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: tty-bridge put <id> <local-file> <remote-path>")
	}
	id, localPath, remotePath := args[0], args[1], args[2]
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory", localPath)
	}

	c, err := makeClient()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	start := time.Now()
	pr := &progressReader{r: f, total: fi.Size(), label: filepath.Base(localPath)}
	written, err := c.SFTPUpload(ctx, id, remotePath, pr, fi.Size())
	pr.finish(err == nil)
	if err != nil {
		return err
	}
	fmt.Printf("uploaded %s -> %s (%s in %s)\n", localPath, remotePath, humanBytes(written), time.Since(start).Truncate(time.Millisecond))
	return nil
}

func cmdGet(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: tty-bridge get <id> <remote-path> <local-file>")
	}
	id, remotePath, localPath := args[0], args[1], args[2]
	if fi, err := os.Stat(localPath); err == nil && fi.IsDir() {
		base := path.Base(remotePath)
		if base == "" || base == "." || base == "/" {
			return fmt.Errorf("cannot derive local filename from remote path %q", remotePath)
		}
		localPath = filepath.Join(localPath, base)
	}
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return err
	}
	tmp := localPath + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}

	c, err := makeClient()
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	start := time.Now()
	n, err := c.SFTPDownload(ctx, id, remotePath, f)
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, localPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	fmt.Printf("downloaded %s -> %s (%s in %s)\n", remotePath, localPath, humanBytes(n), time.Since(start).Truncate(time.Millisecond))
	return nil
}

func cmdSFTPLS(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: tty-bridge sftp-ls <id> [remote-dir]")
	}
	id := args[0]
	dir := ""
	if len(args) >= 2 {
		dir = args[1]
	}
	c, err := makeClient()
	if err != nil {
		return err
	}
	actualDir, entries, err := c.SFTPList(context.Background(), id, dir)
	if err != nil {
		return err
	}
	fmt.Printf("# %s (%d items)\n", actualDir, len(entries))
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	for _, e := range entries {
		name := e.Name
		if e.IsDir {
			name += "/"
		}
		sizeStr := "-"
		if !e.IsDir && e.Size >= 0 {
			sizeStr = humanBytes(e.Size)
		}
		modStr := "-"
		if !e.ModTime.IsZero() {
			modStr = e.ModTime.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%10s\t%s\t%s\n", e.Mode, sizeStr, modStr, name)
	}
	return tw.Flush()
}

func cmdMode(args []string) error {
	c, err := makeClient()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		m, err := c.GetMode(context.Background())
		if err != nil {
			return err
		}
		fmt.Println(m)
		return nil
	}
	m, err := c.SetMode(context.Background(), args[0])
	if err != nil {
		return err
	}
	fmt.Println("mode set to:", m)
	return nil
}

func cmdClose(args []string) error {
	fs := flag.NewFlagSet("close", flag.ContinueOnError)
	var all bool
	fs.BoolVar(&all, "a", false, "close all sessions")
	fs.BoolVar(&all, "all", false, "close all sessions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ids := fs.Args()
	if !all && len(ids) == 0 {
		return fmt.Errorf("usage: tty-bridge close [-a] <id...>")
	}
	if all && len(ids) > 0 {
		return fmt.Errorf("cannot combine -a with session ids")
	}

	c, err := makeClient()
	if err != nil {
		return err
	}
	if all {
		n, err := c.CloseAllSessions(context.Background())
		if err != nil {
			return err
		}
		if n == 0 {
			fmt.Println("当前没有会话")
			return nil
		}
		fmt.Printf("closed all (%d)\n", n)
		return nil
	}
	for _, id := range ids {
		if err := c.CloseSession(context.Background(), id); err != nil {
			return err
		}
		fmt.Println("closed:", id)
	}
	return nil
}

func cmdWeb(args []string) error {
	fs := flag.NewFlagSet("web", flag.ContinueOnError)
	var printOnly bool
	fs.BoolVar(&printOnly, "print-only", false, "print one-time login URL without opening browser")
	if err := fs.Parse(args); err != nil {
		return err
	}

	c, err := makeClient()
	if err != nil {
		return err
	}
	ticket, err := c.CreateWebTicket(context.Background())
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/auth/callback?ticket=%s", c.BaseURL, ticket)
	if printOnly {
		fmt.Println(u)
		return nil
	}
	if err := openBrowser(u); err != nil {
		fmt.Printf("请手动打开以下一次性登录链接（30秒内有效）:\n%s\n", u)
		return nil
	}
	fmt.Printf("已在浏览器打开 tty-bridge 控制台 (%s)\n", c.BaseURL)
	return nil
}

func openBrowser(u string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", u).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	default:
		return exec.Command("xdg-open", u).Start()
	}
}

type progressReader struct {
	r         io.Reader
	total     int64
	read      int64
	lastPrint time.Time
	label     string
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	p.read += int64(n)
	if p.total > 0 && time.Since(p.lastPrint) > 250*time.Millisecond {
		p.lastPrint = time.Now()
		pct := float64(p.read) * 100 / float64(p.total)
		fmt.Fprintf(os.Stderr, "\r上传 %s: %5.1f%% (%s / %s)", p.label, pct, humanBytes(p.read), humanBytes(p.total))
	}
	return n, err
}

func (p *progressReader) finish(ok bool) {
	if p.lastPrint.IsZero() {
		return
	}
	if ok {
		fmt.Fprintf(os.Stderr, "\r上传 %s: 100.0%% (%s / %s)\n", p.label, humanBytes(p.read), humanBytes(p.total))
	} else {
		fmt.Fprintln(os.Stderr)
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
