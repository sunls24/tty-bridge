package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/sunls24/tty-bridge/internal/parser"
)

var ErrIsDirectory = errors.New("remote path is a directory")

// SFTPSession maintains a persistent SFTP connection over a single SSH transport.
type SFTPSession struct {
	id      string
	title   string
	host    string
	port    int
	user    string
	initDir string
	started time.Time

	sshClient  *ssh.Client
	sftpClient *sftp.Client

	mu          sync.RWMutex
	alive       bool
	closedAt    *time.Time
	closeReason string

	stopKA    chan struct{}
	closeOnce sync.Once
	onClose   func(id string)
}

func NewSFTPSession(ctx context.Context, id string, spec *parser.TargetSpec, onClose func(id string)) (*SFTPSession, error) {
	sshClient, err := dialSSH(ctx, spec)
	if err != nil {
		return nil, err
	}

	// Conservative SFTP settings: disable concurrent writes to stay compatible with
	// legacy / Paramiko-based bastion SFTP gateways.
	sftpClient, err := sftp.NewClient(
		sshClient,
		sftp.UseConcurrentWrites(false),
		sftp.MaxPacket(32768),
	)
	if err != nil {
		_ = sshClient.Close()
		return nil, fmt.Errorf("sftp subsystem: %w", err)
	}

	initDir := spec.InitDir
	if initDir == "" {
		if wd, err := sftpClient.Getwd(); err == nil {
			initDir = wd
		}
	}

	s := &SFTPSession{
		id:         id,
		title:      strings.TrimSpace(spec.Title),
		host:       spec.Host,
		port:       spec.Port,
		user:       spec.User,
		initDir:    initDir,
		started:    time.Now(),
		sshClient:  sshClient,
		sftpClient: sftpClient,
		alive:      true,
		stopKA:     make(chan struct{}),
		onClose:    onClose,
	}

	go startKeepAlive(sshClient, s.stopKA, func(reason string) {
		s.Close(reason)
	})

	go func() {
		waitErr := sftpClient.Wait()
		reason := "sftp closed"
		if waitErr != nil {
			reason = "sftp closed: " + waitErr.Error()
		}
		s.markClosed(reason)
	}()

	go func() {
		waitErr := sshClient.Wait()
		reason := "remote closed"
		if waitErr != nil {
			reason = waitErr.Error()
		}
		s.markClosed(reason)
	}()

	return s, nil
}

func (s *SFTPSession) markClosed(reason string) {
	s.closeOnce.Do(func() {
		now := time.Now()
		s.mu.Lock()
		s.alive = false
		s.closedAt = &now
		if s.closeReason == "" {
			s.closeReason = reason
		}
		s.mu.Unlock()

		close(s.stopKA)
		// Close SSH transport first so sftpClient.recv() unblocks immediately even on half-open links.
		_ = s.sshClient.Close()
		_ = s.sftpClient.Close()

		if s.onClose != nil {
			s.onClose(s.id)
		}
	})
}

func (s *SFTPSession) Close(reason string) {
	if reason == "" {
		reason = "closed by client"
	}
	s.markClosed(reason)
}

func (s *SFTPSession) Meta() Meta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := StateAlive
	if !s.alive {
		st = StateClosed
	}
	return Meta{
		ID:           s.id,
		Proto:        parser.ProtoSFTP,
		Title:        s.title,
		Capabilities: []string{CapFile},
		Host:         s.host,
		Port:         s.port,
		User:         s.user,
		InitDir:      s.initDir,
		State:        st,
		StartedAt:    s.started,
		ClosedAt:     s.closedAt,
		CloseReason:  s.closeReason,
	}
}

func (s *SFTPSession) ensureAlive() error {
	s.mu.RLock()
	alive := s.alive
	s.mu.RUnlock()
	if !alive {
		return errors.New("sftp session is closed")
	}
	return nil
}

func (s *SFTPSession) List(dir string) (string, []FileEntry, error) {
	if err := s.ensureAlive(); err != nil {
		return "", nil, err
	}
	target := strings.TrimSpace(dir)
	if target == "" {
		target = s.initDir
	}
	if target == "" {
		target = "."
	}
	infos, err := s.sftpClient.ReadDir(target)
	if err != nil {
		return "", nil, err
	}
	entries := make([]FileEntry, 0, len(infos))
	for _, fi := range infos {
		entries = append(entries, FileEntry{
			Name:    fi.Name(),
			Size:    fi.Size(),
			Mode:    fi.Mode().String(),
			IsDir:   fi.IsDir(),
			ModTime: fi.ModTime(),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return entries[i].Name < entries[j].Name
	})
	return target, entries, nil
}

func (s *SFTPSession) Upload(ctx context.Context, remotePath string, r io.Reader) (int64, error) {
	if err := s.ensureAlive(); err != nil {
		return 0, err
	}
	remotePath = strings.TrimSpace(remotePath)
	if remotePath == "" {
		return 0, errors.New("remote path is required")
	}
	openWrite := func() (*sftp.File, error) {
		return s.sftpClient.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	}
	f, err := openWrite()
	if err != nil && errors.Is(err, os.ErrNotExist) {
		if dir := path.Dir(remotePath); dir != "." && dir != "/" {
			if mkErr := s.sftpClient.MkdirAll(dir); mkErr == nil {
				f, err = openWrite()
			}
		}
	}
	if err != nil {
		return 0, fmt.Errorf("create remote %s: %w", remotePath, err)
	}

	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	n, copyErr := io.Copy(f, &ctxReader{ctx: ctx, r: r})
	stop()
	closeErr := f.Close()
	if copyErr != nil {
		return n, copyErr
	}
	if closeErr != nil {
		return n, closeErr
	}
	return n, nil
}

// OpenRead opens a regular remote file and verifies it is not a directory before streaming.
// Prefers path-based Stat (SSH_FXP_STAT) over f.Stat (SSH_FXP_FSTAT) for compatibility with
// bastion SFTP gateways that do not implement FSTAT.
func (s *SFTPSession) OpenRead(ctx context.Context, remotePath string) (io.ReadCloser, FileEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, FileEntry{}, err
	}
	if err := s.ensureAlive(); err != nil {
		return nil, FileEntry{}, err
	}
	remotePath = strings.TrimSpace(remotePath)
	if remotePath == "" {
		return nil, FileEntry{}, errors.New("remote path is required")
	}

	fi, statErr := s.sftpClient.Stat(remotePath)
	if statErr == nil {
		if fi.IsDir() {
			return nil, FileEntry{}, ErrIsDirectory
		}
	} else if errors.Is(statErr, os.ErrNotExist) || errors.Is(statErr, os.ErrPermission) {
		return nil, FileEntry{}, fmt.Errorf("stat remote %s: %w", remotePath, statErr)
	}

	f, err := s.sftpClient.Open(remotePath)
	if err != nil {
		return nil, FileEntry{}, fmt.Errorf("open remote %s: %w", remotePath, err)
	}
	if fi != nil {
		return f, FileEntry{
			Name:    fi.Name(),
			Size:    fi.Size(),
			Mode:    fi.Mode().String(),
			IsDir:   false,
			ModTime: fi.ModTime(),
		}, nil
	}
	return f, FileEntry{
		Name:  path.Base(remotePath),
		Size:  -1,
		Mode:  "-rw-r--r--",
		IsDir: false,
	}, nil
}
