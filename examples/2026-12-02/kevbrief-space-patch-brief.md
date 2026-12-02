# kevbrief-space ground-segment patch brief

Built only from public vulnerability data (OSV.dev, GitHub Security Advisories, NVD, CISA KEV, FIRST EPSS) and the kevbrief-space v0 SPARTA crosswalk. Not an operator assessment, and not a scan of a real ground segment.

Inventory: the public sample inventory shipped with kevbrief-space (not an operator's network).

Generated 2026-12-02 23:35 UTC. SPARTA v4.0.1. CWE crosswalk v0.

## Executive summary

8 components in the inventory, 82 matched CVEs, 0 in CISA KEV. Patch CVE-2026-46562 on Yamcs first: it is a critical unauthenticated remote code execution on the command path, which outranks EPSS alone.

## How a row earned its place

CISA KEV comes first: known ransomware use, then the newest addition. Every other CVE is ordered by score = EPSS × 100 + exposure + severity. Exposure is +40 on the command path, +30 if internet-facing, and +50 if both. Severity is added only on an exposed component: +25 when CVSS is 9 or higher, +20 if unauthenticated, +15 for remote code execution or command injection. The flags are declared in the inventory. The tool does not discover them. A KEV entry stays above this score.

## Top 10 to patch first

| # | CVE | In the inventory | KEV | EPSS | CVSS | Score | Why |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-46562 | Yamcs | no | 0.9% | 9.8 | 100.9 | Not in CISA KEV. EPSS 0.9% (+0.9). On the command path (+40). CVSS 9.8 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Remote code execution (+15), CWE-94. Score 100.9. |
| 2 | CVE-2026-55559 | Yamcs | no | 0.8% | 9.8 | 100.8 | Not in CISA KEV. EPSS 0.8% (+0.8). On the command path (+40). CVSS 9.8 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Remote code execution (+15), CWE-94. Score 100.8. |
| 3 | CVE-2025-68271 | OpenC3 COSMOS | no | 0.6% | 10.0 | 100.6 | Not in CISA KEV. EPSS 0.6% (+0.6). On the command path (+40). CVSS 10.0 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Remote code execution (+15), CWE-95. Score 100.6. |
| 4 | CVE-2025-49844 | Redis | no | 83.2% | — | 83.2 | Not in CISA KEV. EPSS 83.2% (+83.2). No exposure flag on the affected components (+0). Severity boost applies only on an internet-facing or command-path component (+0). Score 83.2. |
| 5 | CVE-2026-44632 | Yamcs | no | 1.2% | 9.1 | 81.2 | Not in CISA KEV. EPSS 1.2% (+1.2). On the command path (+40). CVSS 9.1 is critical (+25). Remote code execution (+15), CWE-94. Score 81.2. |
| 6 | CVE-2026-46621 | Yamcs | no | 1.0% | 9.1 | 81.0 | Not in CISA KEV. EPSS 1.0% (+1.0). On the command path (+40). CVSS 9.1 is critical (+25). Remote code execution (+15), CWE-94. Score 81.0. |
| 7 | CVE-2026-77602 | OpenC3 COSMOS | no | 0.7% | 9.9 | 80.7 | Not in CISA KEV. EPSS 0.7% (+0.7). On the command path (+40). CVSS 9.9 is critical (+25). Remote code execution (+15), CWE-94. Score 80.7. |
| 8 | CVE-2026-55511 | Yamcs | no | 0.7% | 9.1 | 80.7 | Not in CISA KEV. EPSS 0.7% (+0.7). On the command path (+40). CVSS 9.1 is critical (+25). Remote code execution (+15), CWE-94. Score 80.7. |
| 9 | CVE-2026-55565 | Yamcs | no | 0.6% | 9.9 | 80.6 | Not in CISA KEV. EPSS 0.6% (+0.6). On the command path (+40). CVSS 9.9 is critical (+25). Remote code execution (+15), CWE-94. Score 80.6. |
| 10 | CVE-2026-65600 | Traefik | no | 1.3% | 9.1 | 76.3 | Not in CISA KEV. EPSS 1.3% (+1.3). Internet-facing (+30). CVSS 9.1 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Score 76.3. |

## Each of those, with the SPARTA v0 crosswalk

### 1. CVE-2026-46562

- Inventory: Yamcs (command path)
- Why: Not in CISA KEV. EPSS 0.9% (+0.9). On the command path (+40). CVSS 9.8 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Remote code execution (+15), CWE-94. Score 100.9.
- Advisory: Yamcs Vulnerable to Remote Code Execution via Mission Database algorithm override
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 2. CVE-2026-55559

- Inventory: Yamcs (command path)
- Why: Not in CISA KEV. EPSS 0.8% (+0.8). On the command path (+40). CVSS 9.8 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Remote code execution (+15), CWE-94. Score 100.8.
- Advisory: Yamcs vulnerable to Remote Code Execution via instance-template argument YAML injection (createInstance)
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 3. CVE-2025-68271

- Inventory: OpenC3 COSMOS (command path)
- Why: Not in CISA KEV. EPSS 0.6% (+0.6). On the command path (+40). CVSS 10.0 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Remote code execution (+15), CWE-95. Score 100.6.
- Advisory: openc3-api Vulnerable to Unauthenticated Remote Code Execution
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 4. CVE-2025-49844

- Inventory: Redis (not flagged as exposed)
- Why: Not in CISA KEV. EPSS 83.2% (+83.2). No exposure flag on the affected components (+0). Severity boost applies only on an internet-facing or command-path component (+0). Score 83.2.
- Advisory: Redis Lua Use-After-Free may lead to remote code execution
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0009.03 Known Vulnerability (COTS/FOSS)
- Countermeasures: CM0010 Update Software; CM0011 Vulnerability Scanning; CM0016 CWE List
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(iv)

### 5. CVE-2026-44632

- Inventory: Yamcs (command path)
- Why: Not in CISA KEV. EPSS 1.2% (+1.2). On the command path (+40). CVSS 9.1 is critical (+25). Remote code execution (+15), CWE-94. Score 81.2.
- Advisory: Yamcs Vulnerable to Server-Side Code Injection (RCE) via Janino Expression Engine in `JavaExprAlgorithmExecutionFactory`
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 6. CVE-2026-46621

- Inventory: Yamcs (command path)
- Why: Not in CISA KEV. EPSS 1.0% (+1.0). On the command path (+40). CVSS 9.1 is critical (+25). Remote code execution (+15), CWE-94. Score 81.0.
- Advisory: Yamcs Vulnerable to Authenticated Remote Code Execution (RCE) via Jython Algorithm Code Injection
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 7. CVE-2026-77602

- Inventory: OpenC3 COSMOS (command path)
- Why: Not in CISA KEV. EPSS 0.7% (+0.7). On the command path (+40). CVSS 9.9 is critical (+25). Remote code execution (+15), CWE-94. Score 80.7.
- Advisory: OpenC3 COSMOS: Authenticated remote code execution via the user-writable config overlay (table definitions, cmd/tlm definitions, and script suites)
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 8. CVE-2026-55511

- Inventory: Yamcs (command path)
- Why: Not in CISA KEV. EPSS 0.7% (+0.7). On the command path (+40). CVSS 9.1 is critical (+25). Remote code execution (+15), CWE-94. Score 80.7.
- Advisory: Yamcs vulnerable to authenticated RCE via StreamSQL aggregate-compiler column-name injection in Yamcs `executeSql`
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 9. CVE-2026-55565

- Inventory: Yamcs (command path)
- Why: Not in CISA KEV. EPSS 0.6% (+0.6). On the command path (+40). CVSS 9.9 is critical (+25). Remote code execution (+15), CWE-94. Score 80.6.
- Advisory: Yamcs vulnerable to authenticated remote code execution via unescaped StreamSQL `LIKE` pattern compiled by Janino (`LikeExpression`)
- SPARTA techniques: EX-0009 Exploit Code Flaws; EX-0010 Malicious Code; IA-0007.02 Malicious Commanding via Valid GS
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0017 Coding Standard
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(i), 4(b)(iv)

### 10. CVE-2026-65600

- Inventory: Traefik (internet-facing)
- Why: Not in CISA KEV. EPSS 1.3% (+1.3). Internet-facing (+30). CVSS 9.1 is critical (+25). Unauthenticated (+20), CVSS privileges required none. Score 76.3.
- Advisory: Traefik: Authentication Bypass via Path Traversal in ReplacePathRegex Middleware
- SPARTA techniques: EX-0009 Exploit Code Flaws; IA-0007 Compromise Ground System
- Countermeasures: CM0005 Ground-based Countermeasures; CM0010 Update Software; CM0039 Least Privilege
- SPD-5, as read by kevbrief-space, not an official crosswalk: 4(b)(iv)


---

Built only from public vulnerability data (OSV.dev, GitHub Security Advisories, NVD, CISA KEV, FIRST EPSS) and the kevbrief-space v0 SPARTA crosswalk. Not an operator assessment, and not a scan of a real ground segment. The crosswalk is not an Aerospace Corporation product. A blank SPARTA line means the CWE is not in the v0 file.
