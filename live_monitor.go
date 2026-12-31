package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func runMonitor(ctx context.Context, interval time.Duration, dur time.Duration, quiet bool) (*Report, error) {
	if _, err := gather("tcp"); err != nil {
		return nil, err
	}
	start := time.Now()
	seenEstab := map[string]bool{}
	newConns := 0
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var deadline <-chan time.Time
	if dur > 0 {
		t := time.NewTimer(dur)
		defer t.Stop()
		deadline = t.C
	}
	live := stdoutTTY && !quiet
	if live {
		fmt.Print(cursorHide)
		defer fmt.Print(cursorShow)
	}
	stopped := false
loop:
	for {
		select {
		case <-ctx.Done():
			stopped = true
			break loop
		case <-deadline:
			break loop
		case <-tick.C:
			socks, _ := gather("tcp")
			resolveProcs(socks)
			est, lis := 0, 0
			var fresh []socket
			for _, s := range socks {
				if s.State == "ESTABLISHED" {
					est++
					key := s.Local + "|" + addrPort(s.Remote, s.RPort)
					if !seenEstab[key] {
						seenEstab[key] = true
						newConns++
						fresh = append(fresh, s)
					}
				}
				if s.State == "LISTEN" {
					lis++
				}
			}
			if live {
				renderMonitor(socks, est, lis, newConns, time.Since(start), dur)
			} else if !quiet { // JSON output holds nothing but the report
				for _, s := range fresh {
					fmt.Printf("%s  NEW %s → %s  %s\n", time.Now().Format("15:04:05"), addrPort(s.Local, s.LPort), addrPort(s.Remote, s.RPort), s.Proc)
				}
			}
		}
	}
	if live {
		fmt.Println()
	}
	r := newReport("Connection Monitor", hostname())
	r.Add("Duration", fmtDur(time.Since(start)))
	r.AddHL("New connections seen", strconv.Itoa(newConns))
	if stopped {
		r.Note("Stopped by user.")
	}
	return r, nil
}

func renderMonitor(socks []socket, est, lis, newConns int, el, dur time.Duration) {
	var b strings.Builder
	nl := "\033[K\n"
	w := lineWidth()
	b.WriteString("\033[H")
	b.WriteString(color(strings.Repeat("─", w), cCyan) + nl)
	b.WriteString(color("  ◈  Connection Monitor — live", cBold+cCyan) + nl)
	b.WriteString(color(strings.Repeat("─", w), cCyan) + nl)
	stop := "Ctrl+C to stop"
	if dur > 0 {
		stop = fmt.Sprintf("%s of %s · Ctrl+C to stop", fmtDur(el.Round(time.Second)), fmtDur(dur))
	}
	b.WriteString(fmt.Sprintf("  %s %s", color("[*]", cYellow), color(fmt.Sprintf("Established %d · Listening %d · New %d · %s", est, lis, newConns, stop), cDim)) + nl + nl)
	b.WriteString("  " + color(padRight("Local", 26)+padRight("Remote", 26)+"Process", cCyan+cBold) + nl)
	b.WriteString(color("  "+strings.Repeat("─", w), cDim) + nl)
	shown := 0
	for _, s := range socks {
		if s.State != "ESTABLISHED" {
			continue
		}
		if shown >= 16 {
			break
		}
		shown++
		b.WriteString("  " + color(padRight(addrPort(s.Local, s.LPort), 26), cWhite) + color(padRight(addrPort(s.Remote, s.RPort), 26), cGreen) + color(firstNonEmpty(s.Proc, "-"), cMagenta) + nl)
	}
	b.WriteString("\033[J")
	fmt.Print(b.String())
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	return h
}
