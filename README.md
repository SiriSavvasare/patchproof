<div align="center">

# 🛡️ PatchProof

**A Verified Exploit-and-Patch Loop for Offline Vulnerability Remediation**

<p>
  <img src="[https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)" alt="React" />
  <img src="[https://img.shields.io/badge/TypeScript-5-3178C6?style=flat-square&logo=typescript&logoColor=white](https://img.shields.io/badge/TypeScript-5-3178C6?style=flat-square&logo=typescript&logoColor=white)" alt="TypeScript" />
  <img src="[https://img.shields.io/badge/Vite-6-646CFF?style=flat-square&logo=vite&logoColor=white](https://img.shields.io/badge/Vite-6-646CFF?style=flat-square&logo=vite&logoColor=white)" alt="Vite" />
  <img src="[https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?style=flat-square&logo=tailwindcss&logoColor=white](https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?style=flat-square&logo=tailwindcss&logoColor=white)" alt="Tailwind CSS" />
  <img src="[https://img.shields.io/badge/Mode-100%25_Offline-10B981?style=flat-square](https://img.shields.io/badge/Mode-100%25_Offline-10B981?style=flat-square)" alt="Offline" />
</p>

*No LLM claim is ever trusted without execution proof.*

</div>

---

## 📌 Overview

**PatchProof** is a modern, offline-first security dashboard UI for automated vulnerability remediation. Instead of relying on static pattern matching alone, PatchProof runs a closed-loop **Find → Exploit → Patch → Re-verify** workflow against Python codebases using a local LLM and deterministic execution oracles.

> **Core Principle:** A vulnerability is only marked **confirmed** after a working proof-of-concept exploit succeeds in the sandbox, and a patch is only marked **verified** after the original exploit **fails** and the existing test suite **passes**.

---

## ✨ Key Features

| Feature | Description |
| :--- | :--- |
| **Interactive Findings Workspace** | Track vulnerability candidates, exploit attempts (`1/3`–`3/3`), patch attempts, duration, and final verification status. |
| **Live Attack Graph** | Real-time node/edge visualization of vulnerable and patched code paths. |
| **Proof & Unified Diff Drawer** | Inspect generated PoC exploit payloads, deterministic oracle evidence, and color-coded patch diffs. |
| **One-Click Report Export** | Download complete scan summaries as structured **JSON** or a printable **HTML audit report**. |
| **Local API & Live Sync** | Lightweight local Node.js backend (`127.0.0.1:8787`) serving live dashboard state with zero cloud dependencies. |

---

## 🔄 Verification Pipeline

```text
  [1. AST Scan]  ──▶  [2. Sandbox Exploit]  ──▶  [3. LLM Patch]  ──▶  [4. Dual Re-verify]
   Candidate           Oracle Passes x3           Temp Copy +           Exploit Fails &
   Findings            (Confirmed)                ast.parse()           pytest Passes
