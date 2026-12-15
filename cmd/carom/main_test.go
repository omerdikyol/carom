package main

import (
	"net"
	"testing"
)

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1080": true, "[::1]:1080": true, "127.5.5.5:1": true,
		"0.0.0.0:1080": false, "[::]:1080": false, "192.168.1.5:1080": false, "10.0.0.1:1": false,
	} {
		a, err := net.ResolveTCPAddr("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := isLoopback(a); got != want {
			t.Errorf("%s: got %v want %v", addr, got, want)
		}
	}
}
