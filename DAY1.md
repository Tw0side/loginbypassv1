# Day 1 — HTTP, Burp, and Client-Side Trust

**Lab:** `http://<instructor-ip>:5000/` (or the public tunnel URL)
**Time:** ~3 hours
**Scope:** this lab only. No real credentials, no external targets, no DoS.

> This lab contains **real** command injection and unsafe deserialization.
> Do **not** use `/tools/ping` or `/preferences` today.

---

## 1. What you will be able to do

By the end of today you can:

- Read an HTTP request/response and explain cookies and sessions.
- Use Burp Suite: Intercept, HTTP history, Repeater, Params.
- View page source and find what the client is trusted to enforce.
- Bypass client-side validation and a client-generated CSRF token.
- Write a finding as **source → sink → missing check → impact**.

---

## 2. Access

1. Connect to the lab network.
2. Open the lab URL in Firefox/Chrome.
3. Log in with a lab account:

| Username | Password | Notes |
|---|---|---|
| `100001` | `Password123!` | portal-a |
| `100002` | `Password123!` | portal-b |
| `alice` | `Password123!` | 5 chars — blocked by the UI |
| `bob` | `Password123!` | portal-b |
| `admin` | `Adm1nPass!` | admin |
| `demo` | `123456` | leaked in page source |

Normal login: `100001` / `Password123!`.

---

## 3. Burp setup

1. Burp → **Proxy → Options** → listener `127.0.0.1:8080`.
2. Browser proxy: `127.0.0.1:8080` (or use FoxyProxy).
3. Install Burp's CA certificate so HTTPS works.
4. **Target → Scope** → add the lab host only. Turn on *Use suite scope*.
5. Turn **Intercept on**, browse to `/login`, log in, inspect the POST.

Key tabs: **Proxy → HTTP history**, **Repeater**, **Params**.

---

## 4. Lab map

| Page | Purpose |
|---|---|
| `/login` | Login form; reads `?redirect=` and `?cid=`; sets `lab_csrf` cookie |
| `/verifylogin` | POST target: `username`, `password`, `redirect`, `cid`, `csrf`, `submit` |
| `/dashboard` | Portal home; `Welcome, <username>` |
| `/notes` | Shared notes |
| `/materials` | Course files |
| `/logout` | Ends the session |

The login page source contains comments `# VULN A` through `# VULN E`. Read them.

---

## 5. Exercises

### Exercise 1 — Normal login and session (10 min)

1. Log in as `100001` / `Password123!`.
2. DevTools → **Application → Cookies**.
3. Note the `session` cookie and the `lab_csrf` cookie.

**Question:** which cookie is `HttpOnly`? Which one can JavaScript read?

---

### Exercise 2 — Read the source (15 min)

1. On `/login`, press `Ctrl+U` (view source).
2. Find the `# VULN A` … `# VULN E` comments.
3. Find the leaked test account near `# VULN E`.

**Expected:** `<!-- TODO before prod: remove test account demo / demo / 123456 -->`

**Finding (VULN 6, A02):** credentials disclosed in HTML source.

---

### Exercise 3 — Bypass client-side validation (20 min)

The form only accepts a username of exactly 6 digits. The server does not re-check.

1. Open DevTools → Console on `/login`.
2. Run:

```js
document.getElementById('username').value = 'alice';
document.getElementById('password').value = 'Password123!';
document.getElementById('loginForm').submit();
```

3. Watch Burp: the POST goes to `/verifylogin` with `username=alice`.

**Expected:** `302` to `/dashboard`, dashboard shows `Welcome, alice`.

**Finding (VULN 1, A06):** validation exists only in the browser.

> The leaked `demo` account is also blocked by this rule — this is how you use it.

---

### Exercise 4 — Remove the CSRF token (15 min)

1. Send a successful login POST to **Repeater**.
2. Delete the `csrf` parameter from the body entirely.
3. Send.

**Expected:** still `302` to `/dashboard`. The server never validates it.

**Finding (VULN 4, A01):** CSRF token is client-generated and ignored.

---

### Exercise 5 — Open redirect (15 min)

1. In Repeater, keep valid credentials.
2. Set `redirect=https://example.com`.
3. Send and inspect the response.

**Expected:** `302`, `Location: https://example.com`.

**Finding (VULN 2, A01):** no allowlist on the redirect target.

---

### Exercise 6 — Tenant switch (demo, 10 min)

1. Log in as `100001` (portal-a).
2. Send the login POST with `cid=2`.
3. Look at the dashboard portal name.

**Expected:** dashboard shows `portal-b` — a portal the user does not belong to.

**Finding (VULN 5, A01):** `cid` sets the tenant with no membership check.

---

## 6. Report template

For one finding, submit:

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

Example:

```
Title: Client-side-only username validation
OWASP 2025: A06 Insecure Design
Endpoint: POST /verifylogin
Request: username=alice&password=Password123!&csrf=...&redirect=&cid=
Response: 302 Location: /dashboard
Handler: app.py:81
Missing check: server does not enforce ^[0-9]{6}$
Impact: any username format reaches the DB lookup, enabling enumeration and injection.
Fix: validate the format server-side and reject invalid input.
```

---

## 7. OWASP Top 10:2025 (today's findings)

| Finding | Category |
|---|---|
| Client-side-only validation | A06 Insecure Design |
| Open redirect | A01 Broken Access Control |
| CSRF token ignored | A01 Broken Access Control |
| Tenant `cid` switch | A01 Broken Access Control |
| Leaked test credentials | A02 Security Misconfiguration |

---

## 8. Rules

- Burp **Scope** = lab host only.
- Shared lab: do not wipe the DB or touch other students' sessions.
- Do not attack the instructor's machine or the tunnel provider.
- Do not use `/tools/ping` or `/preferences` today.
- No real credentials anywhere.

---

## 9. Next session

SQL injection, stored XSS, LFI/RFI, command injection, SSRF,
deserialization, and session forgery.
