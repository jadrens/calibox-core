package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// serve: a TCP client sends a big-endian uint64 and gets that many bytes back (0: until it
// hangs up). A datagram starts with its sequence number and send time; the log gets
// "seq delay_ns" for each one.
func serve(args []string) {
	f := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := f.String("listen", "0.0.0.0:8080", "TCP and UDP")
	udpLog := f.String("udp-log", "/dev/null", "")
	f.Parse(args)
	chunk := make([]byte, 128<<10)
	rand.New(rand.NewSource(1)).Read(chunk)
	l, err := net.Listen("tcp", *listen)
	check(err)
	pc, err := net.ListenPacket("udp", *listen)
	check(err)
	pc.(*net.UDPConn).SetReadBuffer(8 << 20)
	lf, err := os.Create(*udpLog)
	check(err)
	w := bufio.NewWriterSize(lf, 1<<20)
	go func() {
		b := make([]byte, 65536)
		for {
			n, _, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if n >= 16 {
				t := mono()
				fmt.Fprintln(w, binary.BigEndian.Uint64(b), t-int64(binary.BigEndian.Uint64(b[8:])))
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var req [8]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				left := binary.BigEndian.Uint64(req[:])
				if left == 0 {
					left = 1 << 62
				}
				for left > 0 {
					n, err := c.Write(chunk[:min(left, uint64(len(chunk)))])
					if err != nil {
						return
					}
					left -= uint64(n)
				}
			}()
		}
	}()
	fmt.Println("READY")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	pc.Close()
	time.Sleep(50 * time.Millisecond)
	check(w.Flush())
}

func socksAddr(a netip.AddrPort) []byte {
	b := append([]byte{1}, a.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}

// socks opens proxy and runs one SOCKS5 command; the bound address comes back.
func socks(proxy string, cmd byte, to netip.AddrPort, deadline time.Time) (net.Conn, netip.AddrPort, error) {
	var bound netip.AddrPort
	c, err := net.DialTimeout("tcp", proxy, time.Until(deadline))
	if err != nil {
		return nil, bound, err
	}
	c.SetDeadline(deadline)
	r := make([]byte, 10)
	if _, err = c.Write([]byte{5, 1, 0}); err == nil {
		_, err = io.ReadFull(c, r[:2])
	}
	if err == nil {
		_, err = c.Write(append([]byte{5, cmd, 0}, socksAddr(to)...))
	}
	if err == nil {
		_, err = io.ReadFull(c, r)
	}
	if err == nil && (r[1] != 0 || r[3] != 1) {
		err = fmt.Errorf("socks reply %v", r[:4])
	}
	if err != nil {
		c.Close()
		return nil, bound, err
	}
	return c, netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), binary.BigEndian.Uint16(r[8:])), nil
}

func request(proxy string, to netip.AddrPort, n uint64, deadline time.Time) (net.Conn, error) {
	var c net.Conn
	var err error
	if proxy == "" {
		c, err = net.DialTimeout("tcp", to.String(), time.Until(deadline))
	} else {
		c, _, err = socks(proxy, 1, to, deadline)
	}
	if err != nil {
		return nil, err
	}
	c.SetDeadline(deadline)
	_, err = c.Write(binary.BigEndian.AppendUint64(nil, n))
	return c, err
}

const bin = 50 * time.Millisecond

func get(args []string) {
	f := flag.NewFlagSet("get", flag.ExitOnError)
	proxy := f.String("socks", "", "SOCKS5 proxy, empty to go directly")
	to := f.String("to", "", "address of pathbench serve")
	secs := f.Duration("for", 0, "length of the bulk download")
	flows := f.Int("flows", 1, "bulk downloads side by side")
	small := f.Int("small", 0, "sequential small downloads, each on a new connection")
	size := f.Uint64("size", 65536, "their size in bytes")
	gap := f.Duration("gap", 0, "idle time before each one, drawn from 0 to twice this")
	limit := f.Duration("limit", 15*time.Second, "longest wait for a small download")
	f.Parse(args)
	dst, err := netip.ParseAddrPort(*to)
	check(err)
	out := map[string]any{}
	if *secs > 0 {
		start := mono()
		end := time.Now().Add(*secs)
		all := make([]int64, *secs/bin+1)
		type res struct {
			bins []int64
			err  error
		}
		ch := make(chan res)
		for range *flows {
			go func() {
				r := res{bins: make([]int64, len(all))}
				defer func() { ch <- r }()
				c, err := request(*proxy, dst, 0, end)
				if err != nil {
					r.err = err
					return
				}
				defer c.Close()
				b := make([]byte, 256<<10)
				for {
					n, err := c.Read(b)
					r.bins[min(int((mono()-start)/int64(bin)), len(all)-1)] += int64(n)
					if err != nil {
						if !errors.Is(err, os.ErrDeadlineExceeded) {
							r.err = err
						}
						return
					}
				}
			}()
		}
		errs := []string{}
		for range *flows {
			r := <-ch
			for i, n := range r.bins {
				all[i] += n
			}
			if r.err != nil {
				errs = append(errs, r.err.Error())
			}
		}
		out["bulk"] = map[string]any{"start": start, "end": mono(), "bin_ns": bin, "bytes": all, "errors": errs}
	}
	ms, failed := []float64{}, 0
	idle := rand.New(rand.NewSource(3))
	for range *small {
		time.Sleep(time.Duration(idle.Float64() * 2 * float64(*gap)))
		t := time.Now()
		c, err := request(*proxy, dst, *size, t.Add(*limit))
		var n int64
		if err == nil {
			n, err = io.CopyN(io.Discard, c, int64(*size))
		}
		if c != nil {
			c.Close()
		}
		if err != nil || uint64(n) != *size {
			failed++
			ms = append(ms, float64(*limit)/1e6)
			continue
		}
		ms = append(ms, float64(time.Since(t).Microseconds())/1000)
	}
	out["small_ms"], out["small_failed"] = ms, failed
	check(json.NewEncoder(os.Stdout).Encode(out))
}

func udp(args []string) {
	f := flag.NewFlagSet("udp", flag.ExitOnError)
	proxy := f.String("socks", "", "SOCKS5 proxy, empty to go directly")
	to := f.String("to", "", "address of pathbench serve")
	pps := f.Float64("pps", 200, "datagrams a second")
	size := f.Int("size", 1000, "payload bytes")
	secs := f.Duration("for", 10*time.Second, "")
	f.Parse(args)
	dst, err := netip.ParseAddrPort(*to)
	check(err)
	via, head := dst, []byte(nil)
	if *proxy != "" {
		ctl, bound, err := socks(*proxy, 3, netip.MustParseAddrPort("0.0.0.0:0"), time.Now().Add(5*time.Second))
		check(err)
		ctl.SetDeadline(time.Time{})
		defer ctl.Close()
		if bound.Addr().IsUnspecified() {
			bound = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), bound.Port())
		}
		via, head = bound, append([]byte{0, 0, 0}, socksAddr(dst)...)
	}
	c, err := net.Dial("udp", via.String())
	check(err)
	b := make([]byte, len(head)+*size)
	copy(b, head)
	rand.New(rand.NewSource(2)).Read(b[len(head)+16:])
	start, n, errs := mono(), uint64(0), 0
	gap := 1e9 / *pps
	for ; float64(n)*gap < float64(*secs); n++ {
		due := start + int64(float64(n)*gap)
		if w := due - mono(); w > 0 {
			time.Sleep(time.Duration(w))
		}
		binary.BigEndian.PutUint64(b[len(head):], n)
		binary.BigEndian.PutUint64(b[len(head)+8:], uint64(mono()))
		if _, err := c.Write(b); err != nil {
			errs++
		}
	}
	end := mono()
	time.Sleep(2 * time.Second) // keep the association open for late repairs
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{
		"start": start, "end": end, "sent": n, "errors": errs, "pps": *pps, "size": *size}))
}
