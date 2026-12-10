package main

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
)

type socket struct {
	Proto    string
	Local    string
	Remote   string
	LPort    int
	RPort    int
	State    string
	UID      string
	Inode    string
	TxQ, RxQ int
	Proc     string // name(pid)
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

func decodeAddr(h string, v6 bool) (string, int) {
	host, portHex, ok := strings.Cut(h, ":")
	if !ok {
		return "?", 0
	}
	port64, _ := strconv.ParseInt(portHex, 16, 32)
	port := int(port64)
	raw, err := hexToBytes(host)
	if err != nil {
		return "?", port
	}
	// /proc stores each 32-bit word little-endian
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	ip := net.IP(raw)
	if v6 {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
	}
	return ip.String(), port
}

func hexToBytes(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, errors.New("odd hex length")
	}
	b := make([]byte, len(s)/2)
	for i := range b {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		b[i] = byte(v)
	}
	return b, nil
}

func parseProcNet(path, proto string) ([]socket, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v6 := strings.HasSuffix(proto, "6")
	var out []socket
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		la, lp := decodeAddr(f[1], v6)
		ra, rp := decodeAddr(f[2], v6)
		st := tcpStates[strings.ToUpper(f[3])]
		if st == "" {
			st = "ST_" + f[3]
		}
		if strings.HasPrefix(proto, "udp") {
			st = "" // UDP is stateless
		}
		tx, rx := 0, 0
		if q := strings.Split(f[4], ":"); len(q) == 2 {
			t, _ := strconv.ParseInt(q[0], 16, 64)
			r, _ := strconv.ParseInt(q[1], 16, 64)
			tx, rx = int(t), int(r)
		}
		out = append(out, socket{Proto: proto, Local: la, Remote: ra, LPort: lp, RPort: rp,
			State: st, UID: f[7], Inode: f[9], TxQ: tx, RxQ: rx})
	}
	return out, nil
}

var procSources = []struct{ path, proto string }{
	{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"},
	{"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"},
}

func gather(which string) ([]socket, error) {
	var all []socket
	found := false
	for _, s := range procSources {
		if which != "all" && !strings.HasPrefix(s.proto, which) {
			continue
		}
		sk, err := parseProcNet(s.path, s.proto)
		if err == nil {
			found = true
			all = append(all, sk...)
		}
	}
	if !found {
		return nil, errors.New("cannot read /proc/net/* (Linux only)")
	}
	return all, nil
}
