<h1 align="center">🦉 OConns</h1>

<p align="center"><b>Socket & Connection Inspector</b><br/>
TCP/UDP sockets · owning processes · listeners · exposure audit · live monitor</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OConns/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only hosts you own or are authorised to examine. OConns is read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OConns is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OConns is a single static Go binary that shows you what's talking on a Linux host. It
reads `/proc/net/{tcp,tcp6,udp,udp6}` directly, decodes the IPv4/IPv6 addresses, socket
states and tx/rx queues, and maps each socket back to the process that owns it
(inode → PID → name) by walking `/proc/*/fd` — the way `ss -p` and `lsof` do. On top of
that it adds a state summary, top remote peers, a per-port filter, a live monitor and an
exposure audit with a grade. Written in **Go, standard library only**.

---

## 💭 Why I built this

`ss` and `lsof` are great, but when I'm triaging a box I want one view that joins the
socket table to the owning process *and* tells me which of those listeners are actually
exposed — without me eyeballing addresses and piping through three tools. OConns reads
`/proc/net` itself so it doesn't depend on `ss` being present or a particular version's
output format, and it maps inodes to PIDs the same way the classic tools do. The exposure
audit is the part I reach for first on an unfamiliar host: it's the quick "what is this
machine offering to the network, and how bad is that?" answer. One static binary, no
dependencies, so it drops onto any Linux box including the locked-down ones.

---

## ✨ Features

- **Socket tables** — TCP and UDP, IPv4 and IPv6, with states and queues.
- **Process resolution** — map each socket to its owning PID and process name.
- **Listeners view** — just the listening sockets.
- **TCP state summary** and **top remote peers**.
- **Per-port filter** — every socket on a given port.
- **Live monitor** — refresh at an interval for a duration (or until Ctrl+C).
- **Exposure audit** — findings and an overall grade.
- **Reports** — TXT, JSON, Markdown, CSV, SARIF.
- **Comparison** with an earlier report: new and gone sockets, new and resolved findings
- **HTML** report

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no dependencies
- From source: Go 1.21 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OConns` from the
[v2.0.0 release](https://github.com/owlsecx/OConns/releases/tag/v2.0.0):

```bash
chmod +x OConns
./OConns --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OConns.git
cd OConns
go build -o OConns .
./OConns --help
```

---

## 🚀 Usage

```bash
OConns                                  # interactive menu
OConns --tcp                            # TCP socket table (default)
OConns --udp                            # UDP socket table
OConns --listen                         # listening sockets only
OConns --states                         # TCP state summary
OConns --peers                          # top remote peers
OConns --port 443                       # everything on one port
OConns --audit                          # exposure audit + grade
OConns --monitor -t 30 --interval 2     # live monitor for 30 s
OConns --audit --save report.sarif      # export findings
OConns --version

OConns --listen --save monday.json          # keep a state
OConns --listen --baseline monday.json      # which listeners are new since then?
```

Run as root for complete process-to-socket mapping; without it, sockets owned by
other users show without their process name.

`--help` lists every option.

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
LICENSE
README.md
go.mod
.gitignore
OConns.desktop
app.go
banner.go
compare.go
cli_mode.go
config_history.go
engines_reports.go
exposure_audit.go
formatting.go
formatting_stats.go
help_box.go
html.go
input_cancellation.go
interactive_modules.go
live_monitor.go
main.go
process_user_resolution.go
settings.go
socket_model_proc_net_parsing.go
ui_primitives.go
```

---

## 🔍 Transparency

OConns is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Go standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OConns/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
