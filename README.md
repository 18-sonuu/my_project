# Packet Analyzer — Pure Python DPI Engine

A pure-Python reimplementation of the original C++ `Packet_analyzer` project.

The project reads classic Ethernet PCAP files, parses IPv4/TCP/UDP traffic, extracts TLS SNI / HTTP Host / DNS query information, classifies applications, tracks connections, and writes a filtered PCAP according to blocking rules.

## Features

- Classic PCAP reader/writer
- Ethernet + IPv4 parsing
- TCP and UDP parsing
- TCP flags, sequence and ACK numbers
- TLS ClientHello SNI extraction
- HTTP `Host` extraction
- DNS query extraction
- Application classification for Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon, Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub and Cloudflare
- Five-tuple connection tracking
- IP blocking
- Port blocking
- Application blocking
- Exact and wildcard domain blocking, e.g. `*.youtube.com`
- Rule persistence (`save/load`)
- Filtered PCAP output
- Human-readable DPI statistics
- No third-party Python packages required

## Requirements

- Windows, Linux or macOS
- Python 3.11+
- No `pip install` is required for the current implementation

Check Python:

```powershell
py --version
```

On systems without the Windows `py` launcher:

```bash
python --version
```

## Quick start

### 1. Inspect packets

```powershell
py main.py analyze test_dpi.pcap 10
```

### 2. Run the DPI engine without blocking

```powershell
py main.py dpi test_dpi.pcap output.pcap --verbose
```

### 3. Block a domain

```powershell
py main.py dpi test_dpi.pcap blocked.pcap --block-domain "*.youtube.com" --verbose
```

### 4. Block an application

```powershell
py main.py dpi test_dpi.pcap blocked.pcap --block-app YouTube --verbose
```

### 5. Block an IP

```powershell
py main.py dpi test_dpi.pcap blocked.pcap --block-ip 192.168.1.100 --verbose
```

### 6. Block a destination port

```powershell
py main.py dpi test_dpi.pcap blocked.pcap --block-port 443 --verbose
```

### 7. Load rules from a file

```powershell
py main.py dpi test_dpi.pcap blocked.pcap --rules blocking_rules.txt --verbose
```

## Rule file format

```text
[BLOCKED_IPS]
192.168.1.100

[BLOCKED_APPS]
YouTube
Facebook

[BLOCKED_DOMAINS]
*.youtube.com
example.com

[BLOCKED_PORTS]
443
```

## Project structure

```text
Packet_analyzer_python/
│
├── main.py
├── requirements.txt
├── README.md
├── convert_notes.md
├── test_dpi.pcap
├── packet_analyzer/
│   ├── __init__.py
│   ├── types.py
│   ├── pcap.py
│   ├── parser.py
│   ├── extractors.py
│   ├── classification.py
│   ├── rules.py
│   ├── tracker.py
│   └── dpi.py
└── tests/
    └── test_dpi.py
```

## Validation

The included test PCAP was used to validate the conversion. The Python DPI engine successfully processed 77 packets, extracted 16 SNI values, classified 22 connections, and detected the sample application's domains.

A wildcard rule for `*.youtube.com` was also validated: the sample produced 2 blocked packets and 75 forwarded packets.

Run the automated tests with:

```powershell
py -m unittest discover -s tests -v
```

## C++ vs Python

The Python implementation intentionally keeps the functional DPI pipeline while simplifying the original multi-threaded load-balancer/fast-path architecture. The simplification is an implementation choice, not a loss of the core packet-analysis and filtering workflow.

See `convert_notes.md` for the component mapping.

## Security / scope note

This project analyzes packet captures and produces filtered PCAP files. It does not automatically intercept or modify live network traffic. Live capture/blocking would require OS-specific packet-capture and firewall integration.

## Web Dashboard

This repository also includes a browser-based Flask dashboard for the analyzer.

Run locally:

```powershell
py -m pip install -r requirements.txt
py app.py
```

Open `http://127.0.0.1:5000` and upload a `.pcap` file. The dashboard shows packet counts, protocol statistics, SNI/domain detections, application distribution, connection statistics, and optional blocking rules. A filtered PCAP can be downloaded from the results page.

### Production start command

For a production web service such as Render, use:

```bash
gunicorn app:app
```
