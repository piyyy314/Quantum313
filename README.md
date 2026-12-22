# ⟁ QUANTUM313 // FORENSIC SYSTEMS WORKBENCH

**THREAT HUNTING · EVIDENCE ANALYSIS · CRYPTOGRAPHIC EXPERIMENTS**

[![CI](https://github.com/piyyy314/Quantum313/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/piyyy314/Quantum313/actions/workflows/ci.yml)
[![GitHub Pages](https://github.com/piyyy314/Quantum313/actions/workflows/deploy.yml/badge.svg?branch=main)](https://github.com/piyyy314/Quantum313/actions/workflows/deploy.yml)
[![Node.js 20 / 22](https://img.shields.io/badge/Node.js-20%20%7C%2022-339933.svg?style=for-the-badge&logo=nodedotjs)](https://nodejs.org/)
[![Simulation scope](https://img.shields.io/badge/scope-research%20%2F%20simulation-lightgrey.svg?style=for-the-badge)](#deployment-boundary)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a.svg?style=for-the-badge)](LICENSE)
[![React 19](https://img.shields.io/badge/React-19-61dafb.svg?style=for-the-badge&logo=react)](https://react.dev/)
[![Vite 6](https://img.shields.io/badge/Vite-6-646cff.svg?style=for-the-badge&logo=vite)](https://vite.dev/)
[![TypeScript 5.8](https://img.shields.io/badge/TypeScript-5.8-3178c6.svg?style=for-the-badge&logo=typescript)](https://www.typescriptlang.org/)

*A browser-based forensic and threat-hunting workbench with a GitHub Pages frontend and a separate server-side development surface.*

**Deployment boundary:** GitHub Pages serves static frontend assets only. Server-side APIs, secrets, local AI, and persistent evidence storage require a separately secured backend. UI panels for kernel telemetry, hardware enclaves, cryptographic workflows, and AI providers must not be treated as live integrations, verified controls, or production security evidence without a tested adapter and provenance record.

[Open the GitHub Pages site](https://piyyy314.github.io/Quantum313/)


---

## 🌟 Overview

**Aegis** is a browser-based cybersecurity research workbench for static-code analysis concepts, forensic workflow visualization, Hardware TEE simulation, and cryptographic threat-intelligence experiments. Real-time eBPF kernel telemetry and hardware-backed attestation are not established by the frontend alone. 

The project expresses a **local-first, least-data design intent**, but this is not a verified offline guarantee. Ollama and any cloud AI provider must be configured separately; enabling a cloud provider can transmit prompts or analysis data outside the workstation. Review server-side routes and data handling before using sensitive evidence.

---

## 🚀 Architectural Core Modules

The interface groups its research and demonstration modules into the following areas:

| Module | Engine / Specification | Functionality |
| :--- | :--- | :--- |
| **Durable Threat Vault** | SHA-256 Merkle Fingerprints & AES-256 | Preserves forensic incident logs with date-range filters, custom time windows, and audit records. |
| **IOC Intel Harvester** | Regex Extraction Engine with Defanger | Harvests IPv4/IPv6, FQDNs, DNN hosts, CVEs, and file hashes with one-click defanging (`hxxp`, `192[.]168...`). |
| **Multi-Format Exporter** | STIX 2.1, CEF, Syslog RFC 5424, CSV | Standardized export pipeline compatible with Splunk, Elastic, QRadar, Microsoft Sentinel, and MISP. |
| **Z3 SMT Solver** | Symbolic Execution (Bitvectors & Arrays) | Computes condition path satisfiability to discover buffer overflows, integer wraparound, and auth bypasses. |
| **Hardware TEE Enclave** | Intel SGX & AMD SEV Simulator | Generates attestation measurements (`MRENCLAVE`, `MRSIGNER`), local key sealing, and enclave quotas. |
| **eBPF Sandbox Tracer** | Kernel Ring-Buffer Tracepoint Concepts | Visualizes eBPF-style event concepts; a live kernel sensor/adapter is not established by the frontend. |
| **YARA Rule Compiler** | Pattern Matcher & Byte Scanner | Compiles hex byte strings and regular expressions against incoming binaries and memory dumps. |
| **AST Vulnerability Scanner**| Abstract Syntax Tree Heuristics | Scans Python/JS source code for CWE-78 (Command Injection), CWE-89 (SQLi), and CWE-502 (Deserialization). |
| **Shannon Entropy Analyzer** | Byte Frequency Distribution | Computes Shannon entropy byte-by-byte to detect packers, cryptographic blobs, and encrypted shellcode. |
| **DH & HKDF Key Exchange** | Ephemeral Modular Exponentiation | Interactive Diffie-Hellman key negotiation with HKDF-SHA256 salt and info derivation. |

---

## 🗄️ Threat Archive & Evidence Vault

The **Threat Archive Vault** provides investigators with durable local storage persistence:

- **Date-Range Filtering**:
  - Quick time presets: `1 Hour`, `24 Hours`, `7 Days`, `30 Days`, or `All Time`.
  - Custom start/end `datetime-local` calendar picker with real-time match counters.
- **MITRE ATT&CK Matrix Cross-Mapping**:
  - Categorizes records by Tactics: *Initial Access (TA0001)*, *Execution (TA0002)*, *Privilege Escalation (TA0004)*, *Defense Evasion (TA0005)*, *Credential Access (TA0006)*, *Command and Control (TA0011)*.
- **Threat Hunter Regex Mode**:
  - Toggle full regex query mode (`/pattern/flags`) to hunt specific syscalls or IP ranges.
- **Investigator Evidence Locker**:
  - Local audit-trail presentation for investigator IDs, timestamps, and action descriptions; this is not independently tamper-proof evidence storage.
  - Cryptographic SHA-256 evidence seal calculated across payload content and timestamp.
- **Visual Cryptographic DNA Fingerprint**:
  - 64-hexadecimal-block grid representing the SHA-256 integrity hash of `localStorage.getItem('aegis_threat_archive')`.
  - Offline tamper detection: instant alerts if local records are altered externally.

---

## 🔒 Security Hardening & CodeQL Remediation

Aegis is hardened according to OWASP guidelines:

- **CodeQL Remediation (`js/missing-rate-limiting`)**:
  - All file-system operations and wildcard SPA static routes are protected by `express-rate-limit` middleware.
  - Mitigates **CWE-770** (Allocation of Resources Without Limits), **CWE-400** (Uncontrolled Resource Consumption), and **CWE-307** (Improper Restriction of Excessive Authentication Attempts).
  - Configured with separate limits for API endpoints and static file delivery to safeguard host resources against Denial of Service (DoS) attacks.
- **Safe AI Fallback**:
  - Gracefully handles transient 503 / 429 rate limits with zero application crashes, supplying deterministic offline heuristic reports when cloud or local AI is unavailable.

---

## 💻 Tech Stack

- **Frontend Runtime**: React 19 SPA, Vite 6, TypeScript 5.8
- **Styling & Motion**: Tailwind CSS v4, Motion
- **Cryptography**: `crypto-js` (AES-256-CBC, PBKDF2, SHA-256), `ethers`
- **Visualization**: Recharts, Lucide Icons
- **Backend & Middleware**: Express 4, `express-rate-limit`, `socket.io`

---

## ⚙️ Quickstart & Installation

### 1. Prerequisites
- **Node.js**: v18.0.0 or higher
- **npm**: v9.0.0 or higher
- *(Optional for 100% Local AI)*: [Ollama](https://ollama.ai) running locally (`ollama run llama3`)

### 2. Install Dependencies
```bash
git clone https://github.com/baalbek313/aegis-security-toolkit.git
cd aegis-security-toolkit
npm install
```

### 3. Start Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your web browser.

### 4. Build for Production
```bash
npm run build
```
Generates production-ready static assets in `./dist` and standalone Node bundle in `./dist/server.cjs`.

### 5. Run Verification Test Suite
```bash
npm run test
```

---

## 🧪 Cryptographic Verification Test Matrix

```
 ✓ src/tests/crypto.test.ts (4 tests)
   ✓ Aegis Secure Cryptographic Handshake and Forensics Envelope Integrity
     ✓ Symmetric encryption should output a valid cipher string
     ✓ Symmetric decryption with the CORRECT passphrase should recover the original plaintext exactly
     ✓ Symmetric decryption with an INCORRECT passphrase should fail to output valid UTF-8 plaintext
     ✓ Container block envelopes should parse correctly

Test Files  1 passed (1)
     Tests  4 passed (4)
```

---

## 📄 License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.

```
========================================================================
🛡️ AEGIS SECURITY ARCHITECTURE : PASSIVE DEFENSE & ENCLAVE INTEGRITY
========================================================================
```
