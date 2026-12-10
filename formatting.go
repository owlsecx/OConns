package main

import (
	"net"
	"strconv"
	"strings"
)

func stateColor(s string) string {
	switch s {
	case "ESTABLISHED":
		return cGreen
	case "LISTEN":
		return cCyan + cBold
	case "TIME_WAIT", "CLOSE_WAIT", "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK":
		return cDim
	case "SYN_SENT", "SYN_RECV", "NEW_SYN_RECV":
		return cYellow
	}
	return cWhite
}

func addrPort(ip string, port int) string {
	p := strconv.Itoa(port)
	if port == 0 {
		p = "*"
	}
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + p
	}
	return ip + ":" + p
}

func isWorld(ip string) bool {
	return ip == "0.0.0.0" || ip == "::" || ip == "*"
}

func isLoopback(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && p.IsLoopback()
}

func socketRows(socks []socket, withProc bool) [][]string {
	var rows [][]string
	for i, s := range socks {
		if i >= CFG.Rows {
			break
		}
		svc := serviceName(s.LPort)
		if svc == "" {
			svc = serviceName(s.RPort)
		}
		cells := []string{s.Proto, addrPort(s.Local, s.LPort), addrPort(s.Remote, s.RPort),
			color(s.State, stateColor(s.State)), svc, userName(s.UID)}
		if withProc {
			cells = append(cells, firstNonEmpty(s.Proc, "-"))
		}
		rows = append(rows, cells)
	}
	return rows
}

func socketHeaders(withProc bool) []string {
	h := []string{"Proto", "Local", "Remote", "State", "Service", "User"}
	if withProc {
		return append(h, "Process")
	}
	return h
}
