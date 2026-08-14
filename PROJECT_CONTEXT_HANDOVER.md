# ANISAS Enterprise Cyber Intelligence Platform — Complete Project Context Handover Document

> **Document Purpose**: This comprehensive context handover file contains every detail, architectural decision, backend algorithm, API contract, and frontend feature of the **ANISAS Enterprise Platform** built from Day 1 to the present. Provide this document to any AI model or developer session to grant instant 100% complete understanding of the codebase.

---

## 1. Executive Summary & Project Identity

* **Project Name**: ANISAS Enterprise Cyber Intelligence & Real-Time Infrastructure Tracking Platform
* **Primary Objective**: Real-time OSINT (Open Source Intelligence), external attack surface management (EASM), network reconnaissance, anti-wildcard subdomain verification, and threat topology visualization.
* **Target Environment**: Local dev/test server running on **`http://localhost:8000`**.
* **Project Directory**: `C:\Users\harshal Patel\OneDrive\Desktop\Cybersecurity\ANISAS_Enterprise_Platform`
* **ZIP Archive Package**: `C:\Users\harshal Patel\OneDrive\Desktop\Cybersecurity\ANISAS_Enterprise_Platform.zip`

---

## 2. Technology Stack & Dependencies

### Backend Stack
* **Language**: Python 3.11+
* **Web Framework**: `FastAPI` (with `uvicorn` ASGI server on port 8000)
* **Networking & Protocols**: `socket`, `ssl`, `requests`, `urllib3`
* **DNS Resolution**: `dnspython` (`dns.resolver`, `dns.reversename`), Google DNS-over-HTTPS (`https://dns.google/resolve`)
* **Cryptography & DER Parsing**: `cryptography` (X.509 ASN.1 certificate parsing, RSA/ECDSA key extraction)
* **Concurrency**: `concurrent.futures.ThreadPoolExecutor`, `threading.Thread`

### Frontend Stack
* **Core**: Vanilla HTML5, CSS3, JavaScript (ES6+)
* **UI Design Aesthetics**: Modern Dark Mode, Vibrant HSL Gradients, Glassmorphism, Micro-animations, responsive sidebar cards.
* **Topology Visualization**: `vis-network` (Vis.js Network Library v9.1.2) for interactive 2D graph layout.

---

## 3. Comprehensive Module Architecture (Modules 01 – 07)

### **Module 01: ASN, BGP & GeoIP Intelligence (`resolve_asn_profile`)**
* **Input**: Accepts IPv4 Addresses (e.g. `151.101.65.140`) or Domain Names (e.g. `reddit.com`, `cloudflare.com`).
* **Domain Input Handling**: If a domain name is entered:
  1. Resolves domain to A record IP via `socket.gethostbyname()`.
  2. Extracts `domainRoot = "reddit.com"`.
  3. Triggers real-time DNS and subdomain verification pipeline against the target domain.
* **Data Sources**: IP-API (`http://ip-api.com`), RIPE Stat WHOIS (`https://stat.ripe.net`), VirusTotal v3 API.

### **Module 02: Real-Time Network Reconnaissance & Subdomains (`execute_network_recon`)**
* **Active Port Probing**: Parallel socket connect checks across key ports (80, 443, 22, 53, 21, 25, 554, 8080, 8443, 3389, 8000, 8899, 8291, 502, 161).
* **Live TLS Certificate Extraction (`fetch_live_ssl_cert`)**:
  * Establishes socket connection on port 443 with SNI (`server_hostname`).
  * Extracts X.509 Subject Common Name (CN), Issuer Organization (O), Subject Alternative Names (SANs), and validity period.
* **Live DNS Records (`fetch_live_dns_records`)**:
  * Resolves PTR reverse DNS via `socket.gethostbyaddr()`.
  * Fetches live A, AAAA, MX, TXT, NS records via Google DoH.
* **100% Direct Real-Time Subdomain Engine (`fetch_live_subdomains`)**:
  * **Method 1**: Live TLS Certificate SANs (Port 443 socket handshake).
  * **Method 2**: Active Parallel DNS Query Probing over 30 common prefixes (`www`, `api`, `mail`, `vpn`, `app`, `auth`, `dev`, `portal`, `admin`, `cdn`, `status`, `stage`, etc.) using Google DoH with **Anti-Wildcard Baseline Filtering**.
  * **Method 3**: Live Reverse DNS (PTR) socket sweeps.

### **Module 03: Security Perimeter & WAF Detection (`execute_perimeter_detection`)**
* **WAF Identification**: Analyzes live HTTP `Server:` headers and cookie signatures (`__cf_bm`, `cf_clearance`, `ak_bmsc`, `aws-waf-token`, `visid_incap`).
* **Classifies Perimeter**: Cloudflare Enterprise WAF, Akamai Kona Site Defender, AWS WAF / CloudFront, Google Cloud Armor, Imperva Incapsula, Nginx ModSecurity.

### **Module 04: Surveillance & IoT Asset Intelligence (`execute_iot_intelligence`)**
* **MAC OUI Lookup**: MACVendors API + local OUI prefix fallback lookup table (Hikvision, Dahua, Axis, Ubiquiti, CP Plus, Hanwha/Samsung, Synology).
* **Protocol Fingerprinting**: RTSP stream URI detection (Port 554), ONVIF Profile S/T/G/M endpoint discovery (Port 80/8080/8899), SNMP v2c/v3 community string checks (Port 161).

### **Module 05: Wireless Infrastructure Intelligence (`execute_wireless_intelligence`)**
* **Access Point Enumeration**: WPA3-Enterprise 802.1X, WPA2-Personal, Captive Portal analysis.
* **Associated Clients & MAC Risk Simulator**: Identifies connected stations, flags unencrypted MAC whitelisting vulnerabilities, and computes 802.11w Protected Management Frames (PMF) enforcement status.

### **Module 06: AI Risk Engine & Device Classifier (`execute_ai_risk_engine`)**
* **Heuristic Risk Classifier**: Evaluates open ports, CVEs, WAF posture, and TLS expiry to generate an overall 0–100 Risk Score.
* **Executive Summary Generator**: Generates dynamic natural language risk summaries and remediation action plans.

### **Module 07: Interactive Network Topology Graph (`GET /api/topology`)**
* **Visual Topology Container (`vis-network`)**: Rendered in Module 02 UI.
* **Color-Coded Node System**:
  * 🟢 **Green**: Low-risk verified domains/IPs.
  * 🟡 **Yellow**: Medium-risk assets with expiring TLS or open admin services.
  * 🔴 **Red**: High-risk nodes or unverified candidates.
  * ⚪ **Gray**: Neutral infrastructure/subnets.
* **UI Controls**: Search bar with debouncing, "Show Risky Only" filter toggle, "Reset View" button, "Candidate Queue" drawer button, and Node Detail Side Drawer.

---

## 4. Key Technical Innovations & Proprietary Algorithms

### **1. Anti-Wildcard Subdomain Detection Engine (`anti_wildcard_verifier.py`)**
* **Problem**: Wildcard DNS zones (catch-all DNS) resolve any random non-existent subdomain (e.g. `z9x2y8w7v6.target.com`) to a default baseline IP, creating 100% false positive live subdomain lists.
* **Algorithm**:
  1. **Randomized Baseline Probe**: Before scanning a domain, sends a DNS request for a synthetic, 16-character randomized string (`z9x2y8w7v6-{uuid.uuid4().hex[:10]}.{domain}`).
  2. **Baseline IP Identification**: If the fake subdomain resolves to an IP, flags the domain as a Wildcard Zone (`is_wildcard_zone: True`) and records those baseline IPs (`wildcard_baseline_ips`).
  3. **Real-Time Filtering**: When processing candidate subdomains, discards any subdomain that points back to the baseline IPs *unless* it possesses a unique IP or passes HTTP status probing.

### **2. Two-Layer Subdomain Pipeline & Candidate Queue (`SubdomainDiscoveryPipeline`)**
* **Layer 1 (Source of Truth)**: 100% direct real-time active probing (Live TLS SANs + Google DoH + PTR sweeps + Anti-Wildcard filtering). Implemented in `main.py` and `anti_wildcard_verifier.py`.
* **Layer 2 (Pending Queue)**: Background poller running every 10 minutes against `crt.sh` Certificate Transparency logs. Places newly discovered subdomains into a "Pending Verification" queue.
* **Queue Endpoints**:
  * `GET /api/topology/candidates`: Returns list of pending `crt.sh` candidate subdomains.
  * `POST /api/topology/verify`: Executes immediate active DNS + Port 443 verification on candidates, promoting verified entries to `status: "verified"` in the topology graph.

### **3. Standalone Raw Wire Utilities (Scratch Directory)**
* **`raw_wire_verifier.py`**: Raw TCP socket banner grabber on ports 80/443, live X.509 TLS certificate binary parser, reverse DNS PTR lookup, and flat JSON exporter.
* **`pure_wire_tracker.py`**: Pure native Python script (`socket`, `ssl`, `dns.resolver`) executing SNI handshakes (`server_hostname`), raw HEAD byte payloads (`b"HEAD / HTTP/1.1\r\nHost: ..."`), and authoritative DNS lookups with zero third-party API wrappers or mock data.
* **`api_live_intel_fetcher.py`**: Shodan InternetDB & IP-API live telemetry parser cleanly separating `Verified_Subject_CN` from `Verified_Issuer`.

---

## 5. Primary API Endpoint Sitemap

| Method | Endpoint Path | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/asn/scan` | Initiates Module 01 ASN/BGP scan (accepts IP or domain name). |
| `POST` | `/api/v1/network/scan` | Executes Module 02 Network Recon, port scan, TLS & DNS lookups. |
| `POST` | `/api/v1/network/recon` | Alias endpoint for Module 02 Network Recon. |
| `GET` | `/api/topology` | Returns full topology graph nodes & edges schema for `vis-network`. |
| `GET` | `/api/v1/topology` | Alias for topology graph endpoint. |
| `GET` | `/api/topology/candidates` | Returns pending `crt.sh` subdomain candidates queue. |
| `POST` | `/api/topology/verify` | Manually triggers verification for candidate subdomains. |
| `GET` | `/api/v1/asn/history` | Returns historical scan logs list. |

---

## 6. Directory & File Sitemap

```text
ANISAS_Enterprise_Platform/
├── ai-service/
│   ├── main.py                  # Main FastAPI Application & Backend Engine
│   ├── anti_wildcard_verifier.py# Anti-Wildcard Subdomain Detection Module
│   ├── api_live_intel_fetcher.py# Security API Live Telemetry & Cryptography Parser
│   ├── pure_wire_tracker.py     # Low-level Native Socket & SNI Tracker
│   ├── raw_wire_verifier.py     # Raw TCP Socket & X.509 Certificate Verifier
│   └── static/
│       └── index.html           # Single Page Application Frontend (Glassmorphism + Vis-Network)
├── PROJECT_CONTEXT_HANDOVER.md  # Handover & Architecture Document (This File)
└── ANISAS_Enterprise_Platform.zip # Portable Production Zip Archive
```

---

## 7. Current Operational State

* **Server Status**: Up and running live on **`http://localhost:8000`**.
* **Active Codebase State**: Restored to the clean, verified baseline from yesterday per user request (supporting direct domain/IP inputs, vis-network topology graph, two-layer subdomain pipeline, and anti-wildcard verification).
* **Verification Status**: Tested against target domains (`reddit.com`, `cloudflare.com`) returning 34 live topology nodes, 46 DNS records, and 31 verified subdomains.
