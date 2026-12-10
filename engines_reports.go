package main

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

func sortSockets(socks []socket) {
	sort.SliceStable(socks, func(i, j int) bool {
		if socks[i].State != socks[j].State {
			return stateRank(socks[i].State) < stateRank(socks[j].State)
		}
		return socks[i].LPort < socks[j].LPort
	})
}

func stateRank(s string) int {
	order := map[string]int{"LISTEN": 0, "ESTABLISHED": 1, "SYN_SENT": 2, "SYN_RECV": 3}
	if r, ok := order[s]; ok {
		return r
	}
	return 9
}

func connReport(which, title string, onlyListen bool, withProc bool) (*Report, error) {
	socks, err := gather(which)
	if err != nil {
		return nil, err
	}
	if onlyListen {
		var l []socket
		for _, s := range socks {
			if s.State == "LISTEN" || (strings.HasPrefix(s.Proto, "udp") && s.Remote == "0.0.0.0" || s.Remote == "::") && s.RPort == 0 {
				l = append(l, s)
			}
		}
		socks = l
	}
	if withProc {
		resolveProcs(socks)
	}
	sortSockets(socks)
	r := newReport(title, hostname())
	est, lis := 0, 0
	for _, s := range socks {
		switch s.State {
		case "ESTABLISHED":
			est++
		case "LISTEN":
			lis++
		}
	}
	r.AddHL("Sockets", strconv.Itoa(len(socks)))
	if !onlyListen {
		r.Add("Established / Listening", fmt.Sprintf("%d / %d", est, lis))
	}
	if withProc && os.Geteuid() != 0 {
		r.Note("Run as root to see processes owned by other users.")
	}
	r.SetTable(socketHeaders(withProc), socketRows(socks, withProc))
	if len(socks) > CFG.Rows {
		r.Note(fmt.Sprintf("Showing %d of %d — raise 'Rows in tables' or save the report.", CFG.Rows, len(socks)))
	}
	return r, nil
}

func stateSummaryReport() (*Report, error) {
	socks, err := gather("tcp")
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, s := range socks {
		counts[s.State]++
	}
	r := newReport("TCP State Summary", hostname())
	r.AddHL("Total TCP sockets", strconv.Itoa(len(socks)))
	type kv struct {
		k string
		v int
	}
	var ks []kv
	for k, v := range counts {
		ks = append(ks, kv{k, v})
	}
	sort.SliceStable(ks, func(i, j int) bool { return ks[i].v > ks[j].v })
	peak := 1
	if len(ks) > 0 {
		peak = ks[0].v
	}
	var rows [][]string
	for _, e := range ks {
		rows = append(rows, []string{color(e.k, stateColor(e.k)), strconv.Itoa(e.v), hbar(float64(e.v)/float64(peak), 26, stateColor(e.k))})
	}
	r.SetTable([]string{"State", "Count", "Distribution"}, rows)
	if counts["TIME_WAIT"] > 500 {
		r.Note(fmt.Sprintf("%d TIME_WAIT sockets — heavy short-lived connection churn.", counts["TIME_WAIT"]))
	}
	return r, nil
}

func peersReport() (*Report, error) {
	socks, err := gather("tcp")
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, s := range socks {
		if s.State == "ESTABLISHED" && !isWorld(s.Remote) && s.Remote != "?" {
			counts[s.Remote]++
		}
	}
	r := newReport("Top Remote Peers", hostname())
	type kv struct {
		k string
		v int
	}
	var ks []kv
	for k, v := range counts {
		ks = append(ks, kv{k, v})
	}
	sort.SliceStable(ks, func(i, j int) bool { return ks[i].v > ks[j].v })
	r.AddHL("Distinct peers", strconv.Itoa(len(ks)))
	var rows [][]string
	for i, e := range ks {
		if i >= CFG.Rows {
			break
		}
		note := ""
		if e.v >= 20 {
			note = color("⚠ high fan-out", cOrange)
		}
		kind := "public"
		if ip := net.ParseIP(e.k); ip != nil && ip.IsPrivate() {
			kind = "private"
		}
		rows = append(rows, []string{e.k, kind, strconv.Itoa(e.v), note})
	}
	r.SetTable([]string{"Remote IP", "Scope", "Connections", "Note"}, rows)
	return r, nil
}

func portReport(port int) (*Report, error) {
	socks, err := gather("all")
	if err != nil {
		return nil, err
	}
	resolveProcs(socks)
	var m []socket
	for _, s := range socks {
		if s.LPort == port || s.RPort == port {
			m = append(m, s)
		}
	}
	sortSockets(m)
	r := newReport(fmt.Sprintf("Sockets on Port %d", port), hostname())
	if svc := serviceName(port); svc != "" {
		r.Add("Service", svc)
	}
	r.AddHL("Matches", strconv.Itoa(len(m)))
	r.SetTable(socketHeaders(true), socketRows(m, true))
	return r, nil
}

func auditReport() (*Report, error) {
	socks, err := gather("all")
	if err != nil {
		return nil, err
	}
	resolveProcs(socks)
	r := newReport("Exposure Audit", hostname())
	var world, local, est int
	for _, s := range socks {
		if s.State == "LISTEN" {
			if isWorld(s.Local) {
				world++
			} else if isLoopback(s.Local) {
				local++
			}
		}
		if s.State == "ESTABLISHED" {
			est++
		}
	}
	r.AddHL("World-exposed listeners", strconv.Itoa(world))
	r.Add("Localhost-only listeners", strconv.Itoa(local))
	r.Add("Established connections", strconv.Itoa(est))
	exposureFindings(socks, r)
	// listener table
	var rows [][]string
	for _, s := range socks {
		if s.State != "LISTEN" {
			continue
		}
		scope := color("world", cRed)
		if isLoopback(s.Local) {
			scope = color("localhost", cGreen)
		} else if !isWorld(s.Local) {
			scope = color("iface", cYellow)
		}
		rows = append(rows, []string{addrPort(s.Local, s.LPort), firstNonEmpty(serviceName(s.LPort), "-"), scope, firstNonEmpty(s.Proc, userName(s.UID))})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	r.SetTable([]string{"Listen address", "Service", "Scope", "Process"}, rows)
	return r, nil
}
