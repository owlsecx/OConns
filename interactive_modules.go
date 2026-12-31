package main

import (
	"context"
	"time"
)

func moduleTCP(ctx context.Context) {
	printHeader("TCP / TCP6 Connections")
	r, err := connReport("tcp", "TCP Connections", false, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleUDP(ctx context.Context) {
	printHeader("UDP / UDP6 Sockets")
	r, err := connReport("udp", "UDP Sockets", false, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleListeners(ctx context.Context) {
	printHeader("Listening Sockets")
	r, err := connReport("all", "Listening Sockets", true, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleStates(ctx context.Context) {
	printHeader("TCP State Summary")
	r, err := stateSummaryReport()
	if handleErr(err) {
		finishReport(r)
	}
}

func modulePeers(ctx context.Context) {
	printHeader("Top Remote Peers")
	r, err := peersReport()
	if handleErr(err) {
		finishReport(r)
	}
}

func modulePort(ctx context.Context) {
	printHeader("Filter by Port")
	section("Input")
	port := askInt("Port (local or remote)", 443, 0, 65535)
	r, err := portReport(port)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleAudit(ctx context.Context) {
	printHeader("Exposure Audit")
	hintMsg("Flags world-exposed services, plaintext ports, exposed databases, fan-out and C2-like ports.")
	r, err := auditReport()
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleMonitor(ctx context.Context) {
	printHeader("Live Connection Monitor")
	section("Options")
	dur := askInt("Duration in seconds (0 = until Ctrl+C)", 0, 0, 86400)
	iv := askFloat("Refresh interval in seconds", 1, 0.2, 60)
	clearScreen()
	r, err := runMonitor(ctx, time.Duration(iv*float64(time.Second)), secs(dur), false)
	if handleErr(err) {
		finishReport(r)
	}
}

func secs(n int) time.Duration { return time.Duration(n) * time.Second }

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "TCP Connections", "Full TCP/TCP6 table with processes", moduleTCP},
		{"2", cGreen, "UDP Sockets", "UDP/UDP6 sockets with processes", moduleUDP},
		{"3", cGreen, "Listeners", "Everything bound and listening", moduleListeners},
		{"4", cCyan, "State Summary", "TCP state distribution", moduleStates},
		{"5", cCyan, "Remote Peers", "Who this host talks to, fan-out", modulePeers},
		{"6", cCyan, "Filter by Port", "All sockets on one port", modulePort},
		{"7", cMagenta, "Exposure Audit", "World-exposed & risky services", moduleAudit},
		{"8", cMagenta, "Live Monitor", "Watch new connections in real time", moduleMonitor},
		{"C", cMagenta, "Compare Reports", "What changed between two JSON reports", moduleCompare},
		{"S", cYellow, "Settings", "User resolution, rows", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Reads /proc/net/{tcp,tcp6,udp,udp6} and /proc/*/fd to map every",
		"socket to its process — like ss -tunap, but with an exposure audit.",
		"Run as root to see processes owned by other users.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OConns --help",
		"OConns --tcp                 OConns --udp        OConns --listen",
		"OConns --states              OConns --peers      OConns --port 443",
		"OConns --audit --json        (exit 3 on HIGH/CRITICAL exposure)",
		"OConns --monitor -t 30       OConns --listen --json",
		"OConns --listen --save monday.json",
		"OConns --listen --baseline monday.json   (what is new since)")
	h.End()
}
