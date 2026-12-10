// OConns — Socket & Connection Inspector
// Reads /proc/net/{tcp,tcp6,udp,udp6}, decodes addresses, states and
// queues, maps each socket to its owning process (inode -> PID -> name),
// and offers listeners, state summaries, top peers, a per-port filter,
// a live monitor and an exposure audit. Standard library only.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+

package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OConns"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Socket & Connection Inspector"
	appModules = "TCP/UDP │ Listeners │ Processes │ States │ Peers │ Exposure"
	bannerWord = "OCONNS"
)

type Config struct {
	Resolve    bool   `json:"resolve_users"`
	Rows       int    `json:"table_rows"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Resolve: true, Rows: 100, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() { c.Rows = max(10, min(c.Rows, 10000)) }

func toolSettings() []setting {
	return []setting{
		{"Resolve UID → user", func() string { return onOff(CFG.Resolve) }, func() { CFG.Resolve = !CFG.Resolve }},
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 10000)
		}},
	}
}
