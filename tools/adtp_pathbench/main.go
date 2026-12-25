// pathbench measures transports over an emulated path, without root.
//
//	pathbench emu    a lossy, long, rate-limited path between two TUN interfaces
//	pathbench serve  answer "send me N bytes" over TCP, log datagrams over UDP
//	pathbench get    download through a SOCKS5 proxy or directly, one JSON line out
//	pathbench udp    send a paced datagram stream the same ways
//
// Every timestamp is CLOCK_MONOTONIC, so logs of different processes line up.
package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// mono is CLOCK_MONOTONIC in nanoseconds, comparable between processes.
func mono() int64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pathbench:", err)
		os.Exit(1)
	}
}

func main() {
	cmds := map[string]func([]string){"emu": emu, "serve": serve, "get": get, "udp": udp}
	if len(os.Args) < 2 || cmds[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: pathbench emu|serve|get|udp [flags]")
		os.Exit(2)
	}
	cmds[os.Args[1]](os.Args[2:])
}
