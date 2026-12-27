<h1 align="center">🦉 ODeauth</h1>

<p align="center"><b>802.11 Deauth/Disassoc Analyzer</b><br/>
Captures · Radiotap · PMF Posture · Waves · Sequence Spoofing · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWireless"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODeauth/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures from networks you own or have
> explicit written permission to test. ODeauth reads capture files offline; it never
> transmits. Unauthorised interference with a network is illegal.

---

## 📌 Overview

> 🔓 **ODeauth is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODeauth is an offline **802.11 deauthentication / disassociation analyzer** written
in Go. It reads pcap and pcapng captures (with radiotap / PPI headers), parses
802.11 management frames, and detects deauth/disassoc attacks by their signatures:
flood rate and attack waves, reason-code profile, 802.11w (PMF) posture of each
targeted BSS, sequence-number spoofing, RSSI splits from cloned MACs, multi-BSSID
sources and channel hopping. It correlates victims to the BSS they were attacked on
and the source doing it, then grades the capture and tags findings with MITRE
ATT&CK. A built-in **offline lab** can craft example deauth frames into a pcap for
study — it never touches a radio. Reports export as `txt`, Markdown, JSON, CSV or
SARIF. Everything runs from an interactive menu, or straight from the command line.

---

## 💭 Why I built this

A deauth attack leaves a very clear fingerprint in a capture — if you know what to
look for. The problem is that "a lot of deauth frames" is not the whole story:
modern attacks spoof sequence numbers, hide behind one MAC on two radios, hop
channels, and get defeated (or not) by 802.11w depending on the exact BSS. I wanted
a tool that reads a capture offline, separates a real injection storm from ordinary
roaming, and *explains the reasoning* — the waves, the PMF verdict, the spoofing
evidence — rather than just counting frames. It never transmits; it only reads. That
is ODeauth.

— Khaled.s.Haddad

---

## ✨ Features

- **Capture parsing** — pcap and pcapng, radiotap / PPI, with full 802.11
  management-frame, information-element, RSN/WPA and EAPOL parsing
- **Attack detection** — deauth/disassoc flood rate, attack-wave segmentation,
  reason-code profiling and machine-cadence injection signatures
- **PMF (802.11w) posture** — per-BSS verdict on whether management-frame
  protection would have defeated the frames
- **Spoofing evidence** — 802.11 sequence-number analysis, RSSI-split detection for
  cloned MACs, multi-BSSID sources and channel-hopping correlation
- **Victim ↔ source correlation** — ties each victim to the BSS it was attacked on
  and the transmitter responsible
- **Vendor lookup** — built-in OUI database and MAC-randomisation classification
- **Offline lab** — craft example deauth / beacon / probe / EAPOL frames into a pcap
  for study (no transmission, ever)
- **Posture grading** from A+ to F with MITRE ATT&CK tagging (T1498, T1499,
  T1557.002)
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`
- **Batch mode** — `--batch DIR` analyses every capture in a folder and prints one
  aggregate posture table (grade, score and severity counts per file), optionally
  writing a per-file report into `--output DIR`
- **CI severity gate** — `--fail-on critical|high|medium|low` exits non-zero when any
  finding reaches that severity, so a pipeline can block on a bad capture
- **Interactive menu** with an in-app help / legal page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODeauth` from the
[v2.0.0 release](https://github.com/owlsecx/ODeauth/releases/tag/v2.0.0):

```bash
chmod +x ODeauth
./ODeauth
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODeauth.git
cd ODeauth
go build -o ODeauth .
./ODeauth
# or install it into your Go bin directory:
go install github.com/owlsecx/ODeauth@latest
```

---

## 🚀 Usage

Launch `ODeauth` with no arguments for the interactive menu, or drive it from the
command line. It reads capture files offline and never transmits:

```bash
# analyse a capture
ODeauth --input capture.pcapng

# tune the flood window and wave-gap, then analyse
ODeauth --input capture.pcap --window 2 --wave-gap 10

# write a SARIF or JSON report
ODeauth --input capture.pcap --format sarif --output deauth.sarif
ODeauth --input capture.pcap --format json  --output deauth.json

# parse-check a capture for CI (exit 0 = ok, 1 = fail)
ODeauth --input capture.pcap --validate && echo "capture OK"

# analyse every capture in a directory into one posture table
ODeauth --batch ./captures

# CI gate: exit non-zero if any finding is HIGH or worse
ODeauth --input capture.pcap --fail-on high

# build an offline example frame in the lab (reason code 3)
ODeauth --reason 3

# see it work on a synthetic capture
ODeauth --demo
```

Run `ODeauth --help` for every flag, and `--howto` for the legal / usage screen.

---

## 🗂️ Project layout

```
main.go          command-line entry point, flag handling and usage
ui.go            terminal colours, banner, prompts, menu and tables
report.go        finding model, A+..F grading, how-to and txt/md/json/csv/sarif export
util.go          statistics, entropy, file I/O and formatting helpers
reader.go        byte reader and hex-dump input parsing
mac.go           MAC formatting, OUI vendor lookup and randomisation classes
capture.go       pcap / pcapng capture loading
radiotap.go      radiotap header parsing
dot11.go         802.11 frame and information-element parsing
rsn.go           RSN / WPA security element parsing
channel.go       frequency / channel / band mapping and signal quality
eapol.go         EAPOL key-frame and PMKID parsing
craft.go         offline frame crafting (beacon, probe, EAPOL, ...)
deauth.go        deauth/disassoc attack analysis engine
deauth_report.go deauth findings, text body and reason-code table
deauth_lab.go    offline deauth lab and synthetic capture generation
deauth_cli.go    deauth CLI wiring, flags, demo and self-test
tui.go           interactive menu and screens
help.go          in-app help pages
```

---

## 🔍 Transparency

ODeauth is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in, and no
transmission.** It uses only the Go standard library, reads the capture files you
give it, writes a report only when you ask, and its "lab" only ever writes frames to
a local pcap for study — it never opens a radio or a socket. Verify it yourself —
read `deauth.go` and `craft.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODeauth/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
