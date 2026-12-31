package session

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/sunls24/tty-bridge/internal/parser"
)

func startMinimalSFTPServer(t *testing.T, onSubsystem func(ch ssh.Channel)) (string, int) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func() {
						for req := range chReqs {
							if req.Type == "subsystem" && len(req.Payload) >= 4 {
								n := binary.BigEndian.Uint32(req.Payload[:4])
								if int(4+n) <= len(req.Payload) && string(req.Payload[4:4+n]) == "sftp" {
									_ = req.Reply(true, nil)
									onSubsystem(ch)
									return
								}
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}(raw)
		}
	}()

	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p
}

func TestSFTPSubsystemCloseAndNonBlockingClose(t *testing.T) {
	// 1. SFTP subsystem drops while SSH transport stays alive -> session promptly marks closed.
	dropCh := make(chan struct{})
	host1, port1 := startMinimalSFTPServer(t, func(ch ssh.Channel) {
		srv, err := sftp.NewServer(ch)
		if err != nil {
			_ = ch.Close()
			return
		}
		go func() {
			<-dropCh
			_ = ch.Close()
		}()
		_ = srv.Serve()
	})

	closedCh := make(chan string, 1)
	s1, err := NewSFTPSession(context.Background(), "sftp-1", &parser.TargetSpec{
		Proto: parser.ProtoSFTP,
		Host:  host1,
		Port:  port1,
		User:  "ops",
	}, func(id string) { closedCh <- id })
	if err != nil {
		t.Fatalf("NewSFTPSession: %v", err)
	}

	close(dropCh)
	select {
	case <-closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected SFTPSession to mark closed when SFTP subsystem drops")
	}
	if s1.Meta().State != StateClosed {
		t.Fatalf("expected StateClosed, got %+v", s1.Meta())
	}

	// 2. Peer stops replying after SFTP handshake (simulating half-open VPN) -> Close() must not hang.
	hold := make(chan struct{})
	defer close(hold)
	host2, port2 := startMinimalSFTPServer(t, func(ch ssh.Channel) {
		// Read SSH_FXP_INIT and reply SSH_FXP_VERSION (version 3), then stall forever without closing ch.
		hdr := make([]byte, 9)
		if _, err := ch.Read(hdr); err != nil {
			return
		}
		// 4-byte length (5) + type SSH_FXP_VERSION (2) + uint32 version (3)
		_, _ = ch.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3})
		<-hold
	})

	s2, err := NewSFTPSession(context.Background(), "sftp-2", &parser.TargetSpec{
		Proto:   parser.ProtoSFTP,
		Host:    host2,
		Port:    port2,
		User:    "ops",
		InitDir: "/",
	}, nil)
	if err != nil {
		t.Fatalf("NewSFTPSession stalled peer: %v", err)
	}

	done := make(chan struct{})
	go func() {
		s2.Close("keepalive timeout")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SFTPSession.Close hung on half-open SFTP connection")
	}
}
