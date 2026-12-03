package server

import (
	"net"
	"net/netip"
	"sync"
)

// Connections consume enclave memory. The backend shares one address and stays below its per-address limit.
const (
	maxConnections        = 1024
	maxConnectionsPerAddr = 256
)

// LimitConnections closes connections past the limits as they arrive.
func LimitConnections(listener net.Listener) net.Listener {
	return &limitedListener{Listener: listener, perAddr: map[netip.Addr]int{}}
}

type limitedListener struct {
	net.Listener
	mu      sync.Mutex
	total   int
	perAddr map[netip.Addr]int
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr := remoteAddr(conn)
		if l.take(addr) {
			return &limitedConn{Conn: conn, release: sync.OnceFunc(func() { l.give(addr) })}, nil
		}
		conn.Close()
	}
}

func remoteAddr(conn net.Conn) netip.Addr {
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return tcp.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

func (l *limitedListener) take(addr netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConnections || l.perAddr[addr] >= maxConnectionsPerAddr {
		return false
	}
	l.total++
	l.perAddr[addr]++
	return true
}

func (l *limitedListener) give(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	l.perAddr[addr]--
	if l.perAddr[addr] == 0 {
		delete(l.perAddr, addr)
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	c.release()
	return c.Conn.Close()
}
