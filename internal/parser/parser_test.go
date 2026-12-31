package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseWinSCPAndPassthrough(t *testing.T) {
	raw := "sftp://ZGVmYXVsdEA2YjJmODA5:p@ss#1?a%ZZ:x+1@Encrypted@10.0.0.10:2222/root"
	res := Parse([]string{raw, "/hostkey=*", "/timeout=30", "/sessionname=192.168.107.3"})
	if res.Passthrough {
		t.Fatalf("unexpected passthrough: %s", res.PassthroughReason)
	}
	if res.Spec.Proto != ProtoSFTP || res.Spec.Host != "10.0.0.10" || res.Spec.Port != 2222 ||
		res.Spec.User != "ZGVmYXVsdEA2YjJmODA5" || res.Spec.Password != "p@ss#1?a%ZZ:x+1@Encrypted" ||
		res.Spec.InitDir != "/root" || res.Spec.Title != "192.168.107.3" {
		t.Fatalf("unexpected spec: %+v", res.Spec)
	}

	if r := Parse([]string{"sftp://alice:ab%40cd@10.0.0.1:22"}); r.Passthrough || r.Spec.Password != "ab@cd" {
		t.Fatalf("expected decoded password, got %+v", r)
	}

	secret := "TopSecretPass999"
	for _, tc := range []struct {
		args []string
		hint string
	}{
		{[]string{"/ini=C:\\tmp\\winscp.ini", "sftp://a:b@10.0.0.1:22"}, "winscp"},
		{[]string{"/rawsettings", "ProxyPassword=" + secret, "sftp://a:b@10.0.0.1:22"}, "winscp"},
		{[]string{"/privatekey=C:\\secret.ppk", "/timeout=15"}, "winscp"},
		{[]string{"ftp://alice:pass@10.0.0.1:21"}, "winscp"},
		{[]string{"MySavedSession"}, "putty"},
	} {
		r := Parse(tc.args)
		if !r.Passthrough || r.ClientHint != tc.hint {
			t.Fatalf("expected passthrough(%s) for %v, got %+v", tc.hint, tc.args, r)
		}
		if strings.Contains(r.PassthroughReason, secret) {
			t.Fatalf("passthrough reason leaked secret: %s", r.PassthroughReason)
		}
	}
}

func TestParsePuTTYAndPwFile(t *testing.T) {
	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwFile, []byte("s3cr3t@123\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res := Parse([]string{"-ssh", "-v", "-no-antispoof", "-hostkey", "SHA256:abc", "-l", "ops", "-P", "2222", "-pwfile", pwFile, "10.0.0.20"})
	if res.Passthrough || res.Spec.Proto != ProtoSSH || res.Spec.User != "ops" || res.Spec.Host != "10.0.0.20" || res.Spec.Port != 2222 || res.Spec.Password != "s3cr3t@123" {
		t.Fatalf("unexpected spec: %+v", res)
	}

	res2 := Parse([]string{"-ssh", "root@10.1.2.3", "-P", "2200", "-pw", "abc@123"})
	if res2.Passthrough || res2.Spec.User != "root" || res2.Spec.Host != "10.1.2.3" || res2.Spec.Port != 2200 || res2.Spec.Password != "abc@123" {
		t.Fatalf("unexpected shorthand spec: %+v", res2)
	}

	if r := Parse([]string{"-pw=MySecretVal", "10.1.2.3"}); !r.Passthrough || strings.Contains(r.PassthroughReason, "MySecretVal") {
		t.Fatalf("expected redacted passthrough reason, got %+v", r)
	}

	for _, args := range [][]string{
		{"-load", "prod"},
		{"-ssh", "-i", "key.ppk", "root@10.1.2.3"},
		{"-telnet", "10.1.2.3"},
	} {
		if r := Parse(args); !r.Passthrough {
			t.Fatalf("expected passthrough for %v", args)
		}
	}
}

func TestParseXshell(t *testing.T) {
	r := Parse([]string{"-newwin", "-newtab", "prod-app", "-url", "ssh://ops:p@ss#1@10.0.0.30:2222"})
	if r.Passthrough || r.Spec == nil || r.ClientHint != "xshell" ||
		r.Spec.Proto != ProtoSSH || r.Spec.Host != "10.0.0.30" || r.Spec.Port != 2222 ||
		r.Spec.User != "ops" || r.Spec.Password != "p@ss#1" || r.Spec.Title != "prod-app" {
		t.Fatalf("unexpected xshell parse result: %+v spec=%+v", r, r.Spec)
	}

	for _, tc := range []struct {
		args []string
		hint string
	}{
		{[]string{"-f", "login.vbs", "-url", "ssh://ops:pw@10.0.0.30:22"}, "xshell"},
		{[]string{"ssh://ops:pw@10.0.0.30:22", "-f", "login.vbs"}, "uri"},
		{[]string{"telnet://ops:pw@10.0.0.30:23"}, "uri"},
	} {
		r := Parse(tc.args)
		if !r.Passthrough || r.ClientHint != tc.hint {
			t.Fatalf("expected %s passthrough for %v, got %+v", tc.hint, tc.args, r)
		}
	}
}
