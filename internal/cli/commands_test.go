package cli

import (
	"flag"
	"strings"
	"testing"
)

func TestParseSessionArgsFlagPositions(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantID   string
		wantJSON bool
		wantCmd  string
	}{
		{
			name:     "flag before id preserves remote flags",
			args:     []string{"--json", "ssh-1", "ls", "-la"},
			wantID:   "ssh-1",
			wantJSON: true,
			wantCmd:  "ls -la",
		},
		{
			name:     "flag after id preserves remote flags",
			args:     []string{"ssh-1", "--json", "ls", "-la"},
			wantID:   "ssh-1",
			wantJSON: true,
			wantCmd:  "ls -la",
		},
		{
			name:     "no flags",
			args:     []string{"ssh-2", "echo", "-n", "hi"},
			wantID:   "ssh-2",
			wantJSON: false,
			wantCmd:  "echo -n hi",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("exec", flag.ContinueOnError)
			var asJSON bool
			fs.BoolVar(&asJSON, "json", false, "")
			id, rem, err := parseSessionArgs(fs, tc.args)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if id != tc.wantID || asJSON != tc.wantJSON || strings.Join(rem, " ") != tc.wantCmd {
				t.Fatalf("got id=%q json=%v cmd=%q", id, asJSON, strings.Join(rem, " "))
			}
		})
	}
}
