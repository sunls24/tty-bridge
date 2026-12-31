package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	ProtoSSH  = "ssh"
	ProtoSFTP = "sftp"
	ProtoGuac = "guac"
)

// TargetSpec is the normalized connection target extracted from client CLI arguments or web ingress.
type TargetSpec struct {
	Proto      string `json:"proto"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	Password   string `json:"password,omitempty"`
	InitDir    string `json:"init_dir,omitempty"`
	Title      string `json:"title,omitempty"`
	URL        string `json:"url,omitempty"`
	Cookie     string `json:"cookie,omitempty"`
	UseProxy   bool   `json:"use_proxy,omitempty"`
	DialProxy  string `json:"-"`
	ProxyToken string `json:"-"`
}

type Result struct {
	Spec              *TargetSpec
	ClientHint        string // "putty" | "winscp" | "xshell" | "uri"
	Passthrough       bool
	PassthroughReason string
}

// Parse normalizes PuTTY, WinSCP, Xshell, and standard ssh:// / sftp:// command-line arguments.
// Unknown proprietary flags or unsupported protocols are marked Passthrough=true so the caller
// can Fail-Open to the original GUI client without consuming one-time bastion credentials.
func Parse(args []string) Result {
	if len(args) == 0 {
		return Result{Passthrough: true, PassthroughReason: "empty arguments"}
	}

	for _, a := range args {
		low := strings.ToLower(a)
		if isURIArg(low) || isWinSCPFlag(low) || isXshellFlag(low) {
			return parseWinSCPOrURI(args)
		}
	}

	return parsePuTTY(args)
}

func isURIArg(low string) bool {
	for _, s := range []string{"sftp://", "ssh://", "ftp://", "ftps://", "scp://", "dav://", "s3://"} {
		if strings.HasPrefix(low, s) {
			return true
		}
	}
	return false
}

func isXshellFlag(low string) bool {
	return low == "-url" || low == "-newtab" || low == "-newwin"
}

func isWinSCPFlag(low string) bool {
	if isSafeWinSCPFlag(low) || low == "/rawsettings" || low == "/command" {
		return true
	}
	for _, p := range []string{"/ini=", "/script=", "/privatekey=", "/certificate="} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func parseWinSCPOrURI(args []string) Result {
	hasWinSCPSwitch := false
	hasXshellSwitch := false
	hasSSHURI := false
	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case isWinSCPFlag(low):
			hasWinSCPSwitch = true
		case isXshellFlag(low):
			hasXshellSwitch = true
		case strings.HasPrefix(low, "ssh://"):
			hasSSHURI = true
		}
	}

	hint := "winscp"
	if hasXshellSwitch && !hasWinSCPSwitch {
		hint = "xshell"
	} else if hasSSHURI && !hasWinSCPSwitch {
		hint = "uri"
	}
	fail := func(reason string) Result {
		return Result{
			ClientHint:        hint,
			Passthrough:       true,
			PassthroughReason: reason,
		}
	}

	var rawURI string
	var title string
	acceptURI := func(raw string) (Result, bool) {
		low := strings.ToLower(raw)
		if strings.HasPrefix(low, "sftp://") || strings.HasPrefix(low, "ssh://") {
			rawURI = raw
			return Result{}, false
		}
		if strings.Contains(raw, "://") {
			return fail("unsupported URI scheme: " + schemeOf(raw)), true
		}
		return fail("unrecognized -url target: " + redactArg(raw)), true
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		low := strings.ToLower(arg)

		if strings.Contains(arg, "://") {
			if r, failed := acceptURI(arg); failed {
				return r
			}
			continue
		}

		// Xshell switches: -url <uri>, -newtab [title], -newwin
		if low == "-url" {
			if i+1 >= len(args) {
				return fail("missing value for -url")
			}
			i++
			if r, failed := acceptURI(args[i]); failed {
				return r
			}
			continue
		}
		if low == "-newtab" {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !strings.HasPrefix(args[i+1], "/") && !strings.Contains(args[i+1], "://") {
				i++
				title = strings.TrimSpace(args[i])
			}
			continue
		}
		if low == "-newwin" {
			continue
		}

		// Proprietary WinSCP switches that must Fail-Open
		if strings.HasPrefix(low, "/ini=") ||
			strings.HasPrefix(low, "/script=") ||
			low == "/command" ||
			strings.HasPrefix(low, "/privatekey=") ||
			strings.HasPrefix(low, "/certificate=") {
			return fail("proprietary WinSCP option: " + redactArg(arg))
		}

		// /rawsettings Key=Val... : Fail-Open if proxy/tunnel settings are present, otherwise safely ignore
		if low == "/rawsettings" {
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "/") && !strings.Contains(args[i+1], "://") {
				i++
				kvLow := strings.ToLower(args[i])
				if strings.HasPrefix(kvLow, "proxy") || strings.HasPrefix(kvLow, "tunnel") {
					return fail("WinSCP proxy/tunnel rawsetting: " + redactArg(args[i]))
				}
			}
			continue
		}

		if strings.HasPrefix(low, "/sessionname=") {
			if v := strings.TrimSpace(arg[len("/sessionname="):]); v != "" {
				title = v
			}
			continue
		}

		if isSafeWinSCPFlag(low) {
			continue
		}

		return fail("unrecognized argument: " + redactArg(arg))
	}

	if rawURI == "" {
		return fail("no sftp:// or ssh:// URI found")
	}

	spec, err := ParseURI(rawURI)
	if err != nil {
		return fail("URI parse failed: " + err.Error())
	}
	if title != "" && spec.Title == "" {
		spec.Title = title
	}
	return Result{Spec: spec, ClientHint: hint}
}

func isSafeWinSCPFlag(low string) bool {
	if low == "/console" || low == "/defaults" || low == "/newinstance" ||
		low == "/implicit" || low == "/explicit" || low == "/nointeractiveinput" || low == "/stdin" {
		return true
	}
	prefixes := []string{
		"/hostkey=", "/timeout=", "/log=", "/xmllog=", "/loglevel=",
		"/logsize=", "/passive=", "/sessionname=",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func parsePuTTY(args []string) Result {
	spec := &TargetSpec{
		Proto: ProtoSSH,
		Port:  22,
	}
	var hostArg string

	for i := 0; i < len(args); i++ {
		arg := args[i]

		switch arg {
		case "-l":
			if i+1 >= len(args) {
				return puttyFail("missing value for -l")
			}
			i++
			spec.User = args[i]
			continue
		case "-P", "-p":
			if i+1 >= len(args) {
				return puttyFail("missing value for " + arg)
			}
			i++
			p, err := strconv.Atoi(args[i])
			if err != nil || p <= 0 || p > 65535 {
				return puttyFail("invalid port")
			}
			spec.Port = p
			continue
		case "-pw":
			if i+1 >= len(args) {
				return puttyFail("missing value for -pw")
			}
			i++
			spec.Password = args[i]
			continue
		case "-pwfile":
			if i+1 >= len(args) {
				return puttyFail("missing value for -pwfile")
			}
			i++
			pw, err := readPasswordFile(args[i])
			if err != nil {
				return puttyFail("read -pwfile failed")
			}
			spec.Password = pw
			continue
		case "-L", "-R", "-D", "-load", "-i", "-m", "-nc", "-proxycmd",
			"-telnet", "-rlogin", "-raw", "-serial", "-supdup":
			return puttyFail("unsupported PuTTY option: " + arg)
		case "-hostkey", "-sshlog", "-sshrawlog", "-sessionlog", "-logoverwrite", "-logappend":
			if i+1 < len(args) && (arg == "-hostkey" || arg == "-sshlog" || arg == "-sshrawlog" || arg == "-sessionlog") {
				i++
			}
			continue
		case "-ssh", "-ssh-connection", "-2", "-4", "-6", "-t", "-T", "-v",
			"-C", "-A", "-a", "-X", "-x", "-no-antispoof", "-batch", "-noagent", "-agent":
			continue
		}

		if strings.HasPrefix(arg, "-") {
			return puttyFail("unrecognized PuTTY option: " + redactArg(arg))
		}

		if hostArg == "" {
			hostArg = arg
		} else {
			return puttyFail("unexpected extra positional argument")
		}
	}

	if hostArg == "" {
		return puttyFail("missing target host")
	}
	if strings.Contains(hostArg, "://") {
		return Result{
			ClientHint:        "uri",
			Passthrough:       true,
			PassthroughReason: "unsupported URI scheme: " + schemeOf(hostArg),
		}
	}

	if at := strings.LastIndex(hostArg, "@"); at != -1 {
		if spec.User == "" {
			spec.User = hostArg[:at]
		}
		hostArg = hostArg[at+1:]
	}

	// A bare session name with no user and no password (e.g. WinSCP stored session) must Fail-Open.
	if spec.User == "" && spec.Password == "" {
		return puttyFail("bare session or host without credentials")
	}

	h, p, err := splitHostPortOptional(hostArg, spec.Port)
	if err != nil {
		return puttyFail("invalid host: " + err.Error())
	}
	spec.Host = h
	spec.Port = p

	return Result{Spec: spec, ClientHint: "putty"}
}

func puttyFail(reason string) Result {
	return Result{
		ClientHint:        "putty",
		Passthrough:       true,
		PassthroughReason: reason,
	}
}

// redactArg strips any value portion from flags/key-value pairs so passwords never leak into logs/dialogs.
func redactArg(arg string) string {
	if idx := strings.IndexByte(arg, '='); idx != -1 {
		return arg[:idx+1] + "<redacted>"
	}
	if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "/") {
		return arg
	}
	return "<arg>"
}

// ParseURI parses ssh:// and sftp:// URIs without net/url.Parse so unescaped
// '@', '#', '?', '%', ':', '+' inside bastion one-time passwords never corrupt parsing.
func ParseURI(raw string) (*TargetSpec, error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	var proto string
	switch {
	case strings.HasPrefix(low, "sftp://"):
		proto = ProtoSFTP
		s = s[len("sftp://"):]
	case strings.HasPrefix(low, "ssh://"):
		proto = ProtoSSH
		s = s[len("ssh://"):]
	default:
		return nil, fmt.Errorf("unsupported scheme")
	}

	if s == "" {
		return nil, fmt.Errorf("empty URI body")
	}

	var userinfo, hostAndPath string
	if at := strings.LastIndex(s, "@"); at != -1 {
		userinfo = s[:at]
		hostAndPath = s[at+1:]
	} else {
		hostAndPath = s
	}

	var hostPort, initDir string
	if slash := strings.IndexByte(hostAndPath, '/'); slash != -1 {
		hostPort = hostAndPath[:slash]
		initDir = hostAndPath[slash:]
		if q := strings.IndexAny(initDir, "?#"); q != -1 {
			initDir = initDir[:q]
		}
		initDir = lenientPercentDecode(initDir)
	} else {
		hostPort = hostAndPath
	}

	if semi := strings.IndexByte(hostPort, ';'); semi != -1 {
		hostPort = hostPort[:semi]
	}

	host, port, err := splitHostPortOptional(hostPort, 22)
	if err != nil {
		return nil, err
	}

	var user, pass string
	if userinfo != "" {
		if colon := strings.IndexByte(userinfo, ':'); colon != -1 {
			user = lenientPercentDecode(userinfo[:colon])
			pass = lenientPercentDecode(userinfo[colon+1:])
		} else {
			user = lenientPercentDecode(userinfo)
		}
	}

	return &TargetSpec{
		Proto:    proto,
		Host:     host,
		Port:     port,
		User:     user,
		Password: pass,
		InitDir:  initDir,
	}, nil
}

func splitHostPortOptional(s string, defaultPort int) (string, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end == -1 {
			return "", 0, fmt.Errorf("unclosed IPv6 bracket")
		}
		host := s[1:end]
		rest := s[end+1:]
		if rest == "" {
			return host, defaultPort, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, fmt.Errorf("unexpected suffix after IPv6 host")
		}
		p, err := strconv.Atoi(rest[1:])
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port")
		}
		return host, p, nil
	}

	if colon := strings.LastIndexByte(s, ':'); colon != -1 && strings.Count(s, ":") == 1 {
		host := s[:colon]
		pStr := s[colon+1:]
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port")
		}
		if host == "" {
			return "", 0, fmt.Errorf("empty host")
		}
		return host, p, nil
	}

	return s, defaultPort, nil
}

// lenientPercentDecode decodes valid %XX sequences and leaves lone '%' untouched.
func lenientPercentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func readPasswordFile(p string) (string, error) {
	data, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func schemeOf(s string) string {
	if idx := strings.Index(s, "://"); idx != -1 {
		return s[:idx]
	}
	return s
}
