package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OConns [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.H("Actions (default: TCP table)")
	u.F("--tcp / --udp", "TCP or UDP socket table")
	u.F("--listen", "Listening sockets only")
	u.F("--states", "TCP state summary")
	u.F("--peers", "Top remote peers")
	u.F("--port N", "All sockets on one port")
	u.F("--audit", "Exposure audit (findings + grade)")
	u.F("--monitor", "Live monitor (with -t)")
	u.H("Options")
	u.F("-t, --duration SEC", "Monitor duration (0 = until Ctrl+C)")
	u.F("--interval SEC", "Monitor refresh interval")
	u.F("--no-resolve", "Do not resolve UID → user name")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif .html")
	u.F("--baseline FILE", "Show what changed since an earlier JSON report")
	u.F("--compare A,B", "Compare two JSON reports")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		tcp, udp, listen, states, peers, audit, monitor bool
		noResolve, jsonOut, noCol, ver, help            bool
		port, dur                                       int
		interval                                        float64
		saveFile                                        string
	)
	fs.BoolVar(&tcp, "tcp", false, "")
	fs.BoolVar(&udp, "udp", false, "")
	fs.BoolVar(&listen, "listen", false, "")
	fs.BoolVar(&states, "states", false, "")
	fs.BoolVar(&peers, "peers", false, "")
	fs.BoolVar(&audit, "audit", false, "")
	fs.BoolVar(&monitor, "monitor", false, "")
	fs.IntVar(&port, "port", -1, "")
	fs.IntVar(&dur, "duration", 0, "")
	fs.IntVar(&dur, "t", 0, "")
	fs.Float64Var(&interval, "interval", 1, "")
	fs.BoolVar(&noResolve, "no-resolve", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.StringVar(&baselineFile, "baseline", "", "")
	compare := fs.String("compare", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if _, err := parseArgs(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if noResolve {
		CFG.Resolve = false
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	if *compare != "" {
		r, err := compareFiles(*compare)
		code := cliFinish(r, err, jsonOut, saveFile)
		if code == 0 && hasStrong(r) {
			return 3
		}
		return code
	}
	var r *Report
	var err error
	switch {
	case udp:
		r, err = connReport("udp", "UDP Sockets", false, true)
	case listen:
		r, err = connReport("all", "Listening Sockets", true, true)
	case states:
		r, err = stateSummaryReport()
	case peers:
		r, err = peersReport()
	case port >= 0:
		r, err = portReport(port)
	case audit:
		r, err = auditReport()
		if err == nil {
			code := cliFinish(r, nil, jsonOut, saveFile)
			if code == 0 {
				for _, f := range r.Findings {
					if sevRank(f.Severity) >= 4 {
						return 3
					}
				}
			}
			return code
		}
	case monitor:
		if interval < 0.05 {
			return cliFail("--interval must be at least 0.05 seconds")
		}
		installSignals()
		ctx := beginOp()
		defer endOp()
		if stdoutTTY && !jsonOut {
			clearScreen()
		}
		r, err = runMonitor(ctx, time.Duration(interval*float64(time.Second)), secs(dur), jsonOut)
	default:
		r, err = connReport("tcp", "TCP Connections", false, true)
	}
	return cliFinish(r, err, jsonOut, saveFile)
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
