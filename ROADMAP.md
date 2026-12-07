# Lab Roadmap — Teaching Plan

Instructor checklist for running the vulnerable Flask lab.
Student-facing handouts: `DAY1.md`, `DAY2.md`, `DAY3.md`, `DAY4.md`.
Full exploit steps: `WRITEUP_BURP.md`.

---

## Before each session

```bash
cd /home/twoside/Desktop/loginbypass
./start_docker.sh          # builds/runs container + tunnel
```

- Share the newly printed **Public** URL (it changes every restart).
- Verify: `<url>/health` → `{"ok":true}`.
- Stop after class: `./stop_lab.sh`.

**Safety:** the lab has real RCE (`/tools/ping`, `/preferences`). Keep it in
Docker; never expose the host shell or port-forward to the internet.

---

## Session overview

| Session | Theme | Vulnerabilities | OWASP 2025 |
|---|---|---|---|
| Day 1 | HTTP, Burp, client-side trust | 1, 2, 4, 5, 6 | A01, A02, A06 |
| Day 2 | Injection and access control | 3, 5, 13 (+1) | A01, A05 |
| Day 3 | Server-side file/command/network | 14, 15, 16, 17 | A01, A05, A08 |
| Optional | Crypto, sessions, hardening | 7, 8, 9, 10, 11, 12 | A02, A03, A04, A07 |

Each session ends with a written finding:
**source → sink → missing check → impact → fix.**

---

## Day 1 — HTTP, Burp, and Client-Side Trust

**Goal:** students are comfortable in Burp and think in source→sink terms.

| Time | Topic |
|---|---|
| 0:00–0:20 | Ethics, authorization, scope, lab rules |
| 0:20–0:45 | Access + Burp setup (proxy, CA, scope) |
| 0:45–1:15 | HTTP, cookies, sessions |
| 1:15–1:40 | Burp tour: Intercept, history, Repeater, Params |
| 1:40–2:25 | Guided exercises 1–6 |
| 2:25–2:45 | Report writing + OWASP mapping |
| 2:45–3:00 | Homework brief |

**Exercises**
1. Normal login as `100001` / `Password123!`; inspect `session` and `lab_csrf`.
2. View source; find `# VULN A–E` and leaked `demo/123456` (VULN 6, A02).
3. Bypass 6-digit rule with `loginForm.submit()` using `alice` (VULN 1, A06).
4. Delete `csrf` in Repeater → still 302 (VULN 4, A01).
5. `redirect=https://example.com` → 302 off-site (VULN 2, A01).
6. Demo `cid=2` → dashboard shows `portal-b` (VULN 5, A01).

**Defer:** SQLi, XSS, LFI/RFI, command injection, SSRF, deserialization.

---

## Day 2 — Injection and Access Control

**Goal:** understand SQLi auth bypass/exfiltration and authorization gaps.

| Time | Topic |
|---|---|
| 0:00–0:10 | Recap + safety |
| 0:10–0:35 | How SQLi works (quotes, comments, UNION) |
| 0:35–1:05 | `admin' --`, `' OR '1'='1' --` |
| 1:05–1:35 | UNION exfiltration through the dashboard |
| 1:35–1:55 | Tenant `cid` authorization gap |
| 1:55–2:25 | Stored XSS on `/notes` |
| 2:25–2:45 | Report + OWASP mapping |
| 2:45–3:00 | Homework |

**Exercises**
1. `username=admin' --&password=x` → `Welcome, admin` (VULN 3, A05).
2. `' OR '1'='1' --` → `Welcome, alice` (VULN 3, A05).
3. UNION SELECT `password_hash` into the dashboard (VULN 3, A05).
4. `100001` + `cid=2` → `portal-b` (VULN 5, A01).
5. Post `<script>alert(document.domain)</script>` to `/notes` (VULN 13, A05).
6. Chain: `cid=2` + notes to show cross-tenant data.

**Fix themes:** parameterized queries, server-side membership checks, output encoding.

---

## Day 3 — Server-Side File, Command, and Network

**Goal:** move from client trust to server-side sinks and build an exploit chain.

| Time | Topic |
|---|---|
| 0:00–0:10 | Recap + RCE safety |
| 0:10–0:40 | Path traversal / LFI / RFI |
| 0:40–1:10 | Command injection |
| 1:10–1:40 | SSRF and internal services |
| 1:40–2:10 | Insecure deserialization |
| 2:10–2:40 | Chain: LFI → `app.py` → internal port → SSRF |
| 2:40–3:00 | Report + debrief |

**Exercises**
1. `/materials?file=nope.txt` → error leaks absolute path (A10).
2. `?file=../app.py` → source + `SECRET_KEY` (VULN 14, A01).
3. `?file=http://...` → RFI (VULN 14, A05).
4. `/tools/ping?host=127.0.0.1;id` → RCE in container (VULN 15, A05).
5. `/tools/fetch?url=http://127.0.0.1:5001/metadata` → SSRF (VULN 16, A01).
6. Forge `prefs` pickle cookie → code execution (VULN 17, A08).

**Discovery chain to teach:** error leak → app root → `app.py` → `127.0.0.1:5001`
→ SSRF. This is how students find the internal service without a hint.

---

## Optional — Crypto, Sessions, Hardening

| Topic | Vulnerability | OWASP 2025 |
|---|---|---|
| Plaintext passwords | VULN 7 | A04 |
| Hardcoded `SECRET_KEY` → forge session | VULN 8 | A04 |
| No rate limiting | VULN 9 | A07 |
| No HTTPS | VULN 10 | A04 |
| CDN without SRI | VULN 11 | A03 |
| Missing headers / clickjacking | VULN 12 | A02 |

Demo: decode and re-sign the Flask session with the hardcoded key.

---

## Assessment

One finding per session using:

```
Title:
OWASP 2025:
Endpoint:
Request:        (method, URL, headers, body)
Response:       (status, key headers/body)
Handler:        (file:line)
Missing check:  (file:line or description)
Impact:         (one sentence)
Fix:            (one line)
```

---

## Files

| File | Use |
|---|---|
| `DAY1.md` | Student handout for Day 1 |
| `DAY2.md` | Student handout for Day 2 |
| `DAY3.md` | Student handout for Day 3 |
| `DAY4.md` | Student handout for Day 4 |
| `WRITEUP_BURP.md` | Full 17-finding walkthrough + flags |
| `README.md` | Setup, Docker, remote access |
| `start_docker.sh` / `stop_lab.sh` | Start/stop the lab |
| `exploits/pickle_gen.py` | Pickle payload generator (Day 3) |
