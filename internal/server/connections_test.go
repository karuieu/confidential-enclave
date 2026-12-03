package server

import (
	"net"
	"net/netip"
	"testing"
)

func TestConnectionsPastTheLimitsAreClosed(t *testing.T) {
	listener := &limitedListener{perAddr: map[netip.Addr]int{}}
	one, two := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for range maxConnectionsPerAddr {
		if !listener.take(one) {
			t.Fatal("refused below the limit")
		}
	}
	if listener.take(one) {
		t.Error("one address went past its limit")
	}
	if !listener.take(two) {
		t.Error("another address was refused")
	}
	listener.give(one)
	if !listener.take(one) {
		t.Error("a closed connection did not free its place")
	}
	listener.total = maxConnections
	if listener.take(netip.MustParseAddr("192.0.2.3")) {
		t.Error("the total limit did not hold")
	}
}

func TestClosingAConnectionFreesItsPlaceOnce(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := LimitConnections(inner).(*limitedListener)
	defer listener.Close()
	dialed, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	conn.Close()
	if listener.total != 0 || len(listener.perAddr) != 0 {
		t.Errorf("total = %d, per address = %v", listener.total, listener.perAddr)
	}
}
