package hub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Serve binds 127.0.0.1:<defaultPort> immediately and periodically attaches any extra
// private CIDRs/IPs as host interfaces appear (e.g. Parallels bridge100).
// Never sets ReadTimeout/WriteTimeout so long-lived WebSocket connections stay open.
func (s *Server) Serve(ctx context.Context, specs []string, defaultPort int) error {
	primaryAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(defaultPort))
	primaryLn, err := net.Listen("tcp", primaryAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", primaryAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var mu sync.Mutex
	bound := map[string]net.Listener{primaryAddr: primaryLn}

	bindExtra := func() {
		if len(specs) == 0 {
			return
		}
		addrs, hosts, err := ResolveListenAddrs(specs, defaultPort)
		if err != nil {
			return
		}
		s.addAllowedHosts(hosts)
		for _, addr := range addrs {
			if addr == primaryAddr {
				continue
			}
			mu.Lock()
			_, exists := bound[addr]
			mu.Unlock()
			if exists {
				continue
			}
			ln, lerr := net.Listen("tcp", addr)
			if lerr != nil {
				continue
			}
			mu.Lock()
			bound[addr] = ln
			mu.Unlock()
			go func(a string, l net.Listener) {
				defer func() {
					mu.Lock()
					delete(bound, a)
					mu.Unlock()
				}()
				_ = httpSrv.Serve(l)
			}(addr, ln)
		}
	}

	bindExtra()

	primaryErrCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(primaryLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			primaryErrCh <- err
		}
	}()

	scanCtx, cancelScan := context.WithCancel(ctx)
	scanDone := make(chan struct{})
	if len(specs) > 0 {
		go func() {
			defer close(scanDone)
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-scanCtx.Done():
					return
				case <-ticker.C:
					bindExtra()
				}
			}
		}()
	} else {
		close(scanDone)
	}

	shutdown := func(graceful bool) {
		cancelScan()
		<-scanDone
		s.Close()
		if graceful {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		} else {
			_ = httpSrv.Close()
		}
		mu.Lock()
		for _, ln := range bound {
			_ = ln.Close()
		}
		mu.Unlock()
	}

	select {
	case <-ctx.Done():
		shutdown(true)
		return nil
	case err := <-primaryErrCh:
		shutdown(false)
		return err
	}
}

// ResolveListenAddrs expands --listen specs (each ip:port or cidr:port) into concrete
// bind addresses, always including 127.0.0.1:<defaultPort>, and rejects 0.0.0.0 / :: / public IPs.
func ResolveListenAddrs(specs []string, defaultPort int) ([]string, map[string]struct{}, error) {
	seen := make(map[string]struct{})
	var addrs []string
	hosts := make(map[string]struct{})

	addAddr := func(ip net.IP, port int) error {
		if ip == nil || ip.IsUnspecified() {
			return fmt.Errorf("refusing to bind unspecified address %v (0.0.0.0/:: is forbidden)", ip)
		}
		if !isAllowedBindIP(ip) {
			return fmt.Errorf("refusing to bind public/non-private IP %s", ip.String())
		}
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			addrs = append(addrs, addr)
		}
		hosts[strings.ToLower(addr)] = struct{}{}
		if ip.IsLoopback() {
			hosts[fmt.Sprintf("localhost:%d", port)] = struct{}{}
		}
		return nil
	}

	// Always bind local loopback for local shim & CLI.
	if err := addAddr(net.ParseIP("127.0.0.1"), defaultPort); err != nil {
		return nil, nil, err
	}

	for _, raw := range specs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// CIDR form: 10.211.55.0/24 or 10.211.55.0/24:17654
		if strings.Contains(raw, "/") {
			cidrPart := raw
			port := defaultPort
			if idx := strings.LastIndexByte(raw, ':'); idx > strings.LastIndexByte(raw, '/') {
				p, err := strconv.Atoi(raw[idx+1:])
				if err != nil || p <= 0 || p > 65535 {
					return nil, nil, fmt.Errorf("invalid port in listen spec %q", raw)
				}
				port = p
				cidrPart = raw[:idx]
			}
			_, ipNet, err := net.ParseCIDR(cidrPart)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid CIDR %q: %w", cidrPart, err)
			}
			matched, err := matchingLocalIPs(ipNet)
			if err != nil {
				return nil, nil, err
			}
			for _, ip := range matched {
				if err := addAddr(ip, port); err != nil {
					return nil, nil, err
				}
			}
			continue
		}

		// Explicit ip:port or bare ip
		host, portStr, err := net.SplitHostPort(raw)
		port := defaultPort
		if err != nil {
			host = raw
		} else {
			p, err := strconv.Atoi(portStr)
			if err != nil || p <= 0 || p > 65535 {
				return nil, nil, fmt.Errorf("invalid port in listen spec %q", raw)
			}
			port = p
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid IP in listen spec %q", raw)
		}
		if err := addAddr(ip, port); err != nil {
			return nil, nil, err
		}
	}

	return addrs, hosts, nil
}

func matchingLocalIPs(ipNet *net.IPNet) ([]net.IP, error) {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range ifAddrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if ipNet.Contains(ip) {
			out = append(out, ip)
		}
	}
	return out, nil
}

var cgnatNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

func isAllowedBindIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && cgnatNet.Contains(ip4) {
		return true
	}
	return false
}
