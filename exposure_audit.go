package main

import (
	"fmt"
	"strconv"
)

func exposureFindings(socks []socket, r *Report) {
	listeners := 0
	for _, s := range socks {
		if s.State != "LISTEN" {
			continue
		}
		listeners++
		world := isWorld(s.Local)
		svc := firstNonEmpty(serviceName(s.LPort), "port "+strconv.Itoa(s.LPort))
		proc := firstNonEmpty(s.Proc, "uid "+userName(s.UID))
		if world {
			if name, ok := sensitivePorts[s.LPort]; ok {
				r.AddFinding(Finding{ID: "CONN-DBEXPOSED", Severity: SevHigh, Title: name + " is listening on all interfaces (" + addrPort(s.Local, s.LPort) + ")",
					Subject: proc, ATTCK: []string{"T1021"}, CWE: "CWE-668",
					Description: name + " should normally bind to localhost or a private interface only.",
					Remediation: "Bind to 127.0.0.1 or restrict with a firewall; require authentication."})
			} else if pt, ok := plaintextPorts[s.LPort]; ok {
				r.AddFinding(Finding{ID: "CONN-PLAIN", Severity: SevMedium, Title: pt + " (plaintext) exposed on " + addrPort(s.Local, s.LPort),
					Subject: proc, CWE: "CWE-319", Description: pt + " sends data without encryption.",
					Remediation: "Use the TLS equivalent and restrict exposure."})
			} else {
				r.AddFinding(Finding{ID: "CONN-LISTEN", Severity: SevLow, Title: svc + " listening on all interfaces (" + addrPort(s.Local, s.LPort) + ")",
					Subject: proc, Description: "Reachable from any network this host is on.",
					Remediation: "Confirm this service should be world-reachable; otherwise bind to localhost."})
			}
		}
	}
	// fan-out: one remote IP with many connections, or many connections to one remote port
	remoteCount := map[string]int{}
	estab := 0
	for _, s := range socks {
		if s.State == "ESTABLISHED" && !isLoopback(s.Remote) && s.Remote != "0.0.0.0" && s.Remote != "::" {
			remoteCount[s.Remote]++
			estab++
		}
	}
	for ip, n := range remoteCount {
		if n >= 20 {
			r.AddFinding(Finding{ID: "CONN-FANOUT", Severity: SevMedium, Title: fmt.Sprintf("%d simultaneous connections to %s", n, ip),
				Subject: ip, ATTCK: []string{"T1071"}, Description: "A large connection fan-out to one peer can indicate scraping, C2 or a proxy."})
		}
	}
	// connections to classic C2 / proxy ports
	for _, s := range socks {
		if s.State == "ESTABLISHED" {
			switch s.RPort {
			case 4444, 1337, 31337, 6667, 6697, 9001:
				r.AddFinding(Finding{ID: "CONN-SUSPORT", Severity: SevMedium, Title: fmt.Sprintf("Connection to suspicious port %d (%s)", s.RPort, s.Remote),
					Subject: firstNonEmpty(s.Proc, s.Remote), ATTCK: []string{"T1571"},
					Description: "Ports like 4444/1337/31337/IRC are common for reverse shells and C2.", Evidence: addrPort(s.Remote, s.RPort)})
			}
		}
	}
	if listeners == 0 && len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No listening sockets and no exposure issues", Subject: "host"})
	} else if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: fmt.Sprintf("%d listener(s); none world-exposed in a risky way", listeners), Subject: "host"})
	}
}
