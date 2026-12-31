package main

import (
	"os"
	"strings"
)

// resolveProcs fills in socket.Proc for the given inodes by scanning /proc/*/fd.
func resolveProcs(socks []socket) {
	want := map[string]bool{}
	for _, s := range socks {
		if s.Inode != "0" && s.Inode != "" {
			want[s.Inode] = true
		}
	}
	if len(want) == 0 {
		return
	}
	owner := map[string]string{}
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid := p.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		fds, err := os.ReadDir("/proc/" + pid + "/fd")
		if err != nil {
			continue
		}
		var name string
		for _, fd := range fds {
			link, err := os.Readlink("/proc/" + pid + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino := link[8 : len(link)-1]
			if want[ino] {
				if name == "" {
					b, _ := os.ReadFile("/proc/" + pid + "/comm")
					name = strings.TrimSpace(string(b))
				}
				owner[ino] = name + "(" + pid + ")"
			}
		}
	}
	for i := range socks {
		socks[i].Proc = owner[socks[i].Inode]
	}
}

var userCache = map[string]string{}

func userName(uid string) string {
	if !CFG.Resolve {
		return uid
	}
	if n, ok := userCache[uid]; ok {
		return n
	}
	name := uid
	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Split(line, ":")
			if len(f) >= 3 && f[2] == uid {
				name = f[0]
				break
			}
		}
	}
	userCache[uid] = name
	return name
}

var services = map[int]string{
	20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp",
	69: "tftp", 80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios", 139: "smb",
	143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "submission",
	631: "ipp", 636: "ldaps", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle",
	2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "dev-http", 3306: "mysql", 3389: "rdp", 5432: "postgres",
	5900: "vnc", 5901: "vnc", 6379: "redis", 6443: "kube-api", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
	9000: "http-alt", 9090: "prometheus", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

func serviceName(port int) string { return services[port] }

// plaintextPorts carry credentials/data in the clear.
var plaintextPorts = map[int]string{21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 161: "SNMP", 514: "syslog", 11211: "memcached"}

// sensitivePorts should rarely be exposed to the world.
var sensitivePorts = map[int]string{3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
	2375: "Docker API", 2379: "etcd", 11211: "memcached", 5900: "VNC", 3389: "RDP", 6443: "Kubernetes API", 9090: "Prometheus", 1433: "MSSQL", 5984: "CouchDB"}
