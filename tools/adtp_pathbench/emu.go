package main

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

type pkt struct {
	at int64
	b  []byte
}

type dir struct {
	in, bytes, lost, overflow, queued atomic.Int64
}

// channel is independent loss, or Gilbert-Elliott loss with everything lost in the bad state.
type channel struct {
	r        *rand.Rand
	p        float64
	pgb, pbg float64
	burst    bool
	bad      bool
}

func newChannel(p, burst float64, seed int64) *channel {
	c := &channel{r: rand.New(rand.NewSource(seed)), p: p, burst: burst > 0}
	if c.burst {
		c.pbg = 1 / burst
		c.pgb = p * c.pbg / (1 - p)
	}
	return c
}

func (c *channel) lose() bool {
	switch {
	case !c.burst:
		return c.r.Float64() < c.p
	case c.bad:
		c.bad = c.r.Float64() >= c.pbg
	default:
		c.bad = c.r.Float64() < c.pgb
	}
	return c.bad
}

func tun(name string) *os.File {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR, 0)
	check(err)
	var ifr [40]byte
	copy(ifr[:], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = 0x1001 // IFF_TUN|IFF_NO_PI
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0x400454ca, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		check(e)
	}
	return os.NewFile(uintptr(fd), name)
}

func (d *dir) run(from, to *os.File, ch *channel, mbit float64, delay, queue, policer, jitter int64, before bool) {
	out := make(chan pkt, 1<<17)
	go func() {
		for k := range out {
			if w := k.at - mono(); w > 0 {
				time.Sleep(time.Duration(w))
			}
			to.Write(k.b)
		}
	}()
	var free, lastAt, jit int64
	tokens := policer
	lastNow := mono()
	jitStep := max(jitter/4, 1)
	buf := make([]byte, 65536)
	for {
		n, err := from.Read(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "emu:", err)
			return
		}
		now := mono()
		d.in.Add(1)
		d.bytes.Add(int64(n))
		if before && ch.lose() {
			d.lost.Add(1)
			continue
		}
		txNs := int64(float64(n+14) * 8 / mbit * 1000) // 14: the Ethernet header
		var baseAt int64
		if policer > 0 {
			if now > lastNow {
				tokens = min(policer, tokens+(now-lastNow))
				lastNow = now
			}
			d.queued.Store(0)
			if tokens < txNs {
				d.overflow.Add(1)
				continue
			}
			tokens -= txNs
			baseAt = now
		} else {
			free = max(free, now)
			d.queued.Store(free - now)
			if free-now > queue {
				d.overflow.Add(1)
				continue
			}
			free += txNs
			baseAt = free
		}
		if !before && ch.lose() {
			d.lost.Add(1)
			continue
		}
		extra := int64(0)
		if jitter > 0 {
			jit = int64(0.85*float64(jit)) + ch.r.Int63n(2*jitStep+1) - jitStep
			jit = max(0, min(jitter, jit))
			extra = jit
		}
		at := max(lastAt, baseAt+delay+extra)
		lastAt = at
		out <- pkt{at, append([]byte(nil), buf[:n]...)}
	}
}

func emu(args []string) {
	f := flag.NewFlagSet("emu", flag.ExitOnError)
	loss := f.Float64("loss", 0, "percent, each way")
	burst := f.Float64("burst", 0, "mean burst length in packets, 0 for independent loss")
	rate := f.Float64("rate", 100, "Mbit/s, each way, IP packets plus 14 bytes")
	delay := f.Duration("delay", 60*time.Millisecond, "one way")
	queue := f.Duration("queue", 120*time.Millisecond, "longest wait in the tail-drop queue")
	policer := f.Duration("policer", 0, "token-bucket policer burst duration (0 disables; drops excess immediately with zero queue delay)")
	jitter := f.Duration("jitter", 0, "correlated wireless one-way delay jitter ceiling")
	seed := f.Int64("seed", 1, "")
	before := f.Bool("loss-before-queue", false, "lose packets before the bottleneck instead of behind it")
	trace := f.String("trace", "/dev/null", "counters every 50 ms: t, then in bytes lost overflow queue_us for each way")
	f.Parse(args)
	l, r := tun("left"), tun("right")
	down, up := &dir{}, &dir{}
	go down.run(l, r, newChannel(*loss/100, *burst, *seed*2), *rate, int64(*delay), int64(*queue), int64(*policer), int64(*jitter), *before)
	go up.run(r, l, newChannel(*loss/100, *burst, *seed*2+1), *rate, int64(*delay), int64(*queue), int64(*policer), int64(*jitter), *before)
	log, err := os.Create(*trace)
	check(err)
	row := func() {
		fmt.Fprint(log, mono())
		for _, d := range []*dir{down, up} {
			fmt.Fprint(log, " ", d.in.Load(), " ", d.bytes.Load(), " ", d.lost.Load(), " ", d.overflow.Load(), " ", d.queued.Swap(0)/1000)
		}
		fmt.Fprintln(log)
	}
	fmt.Println("READY")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	tick := time.Tick(50 * time.Millisecond)
	for {
		select {
		case <-tick:
			row()
		case <-sig:
			row()
			return
		}
	}
}
