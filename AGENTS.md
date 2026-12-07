# AGENTS.md — Flask Backend for the Existing Login Lab UI

## Hard constraint: use the existing template
The file `templates/login.html` is ALREADY PROVIDED. Do not generate, modify, restyle, or "improve" it. Do not rename its fields. Do not remove its `# VULN A–E` comments. Your job is to write the backend that the existing HTML talks to.

The template's form contract (read from the HTML, do not change):
- `POST /verifylogin`
- fields: `username`, `password`, `redirect` (hidden), `cid` (hidden), `csrf` (hidden), `submit`
- the page reads `?redirect=` and `?cid=` from the query string and copies them into the hidden fields
- the page reads a cookie named `lab_csrf` and copies it into the `csrf` hidden field
- client-side validation (jQuery Validate) enforces `username` = exactly 6 digits
- success target is `/dashboard`
- "Forgot Password?" link points to `/forgotpassword`
- "Sign up" link points to `/signup`

If any of these do not match the provided HTML, the HTML is correct and your backend is wrong. Re-read the HTML before writing routes.

## Deployment model
- Runs on the instructor's machine, bound to `0.0.0.0:5000`, `debug=False`.
- Accessed by students over the LAN via `http://<instructor-ip>:5000/`.
- Shared lab: each student gets their own Flask session cookie. Do not use a global "current user".
- Do NOT expose to the internet. README must say "trusted LAN only".

## File layout (do not create templates/login.html)
login-lab/
├── app.py # Flask routes + DB init
├── seed.py # users + portals
├── templates/
│ └── login.html # ALREADY EXISTS — do not overwrite
├── static/
│ └── style.css # optional, empty is fine
└── README.md # instructor + student instructions

text

If `templates/login.html` is missing when you start, STOP and ask for it. Do not fabricate a replacement.

## Routes the existing HTML requires
- `GET /` and `GET /login` → `render_template("login.html")`
- `POST /verifylogin` → handle the five fields, set session, redirect
- `GET /dashboard` → require session, show `Welcome, <username>` + portal name
- `GET /logout` → clear session, redirect to `/login`
- `GET /forgotpassword` → simple placeholder page (no logic needed)
- `GET /signup` → simple placeholder page (no logic needed)
- `GET /health` → `{"ok": true}` so the instructor can test from another machine

Add a red lab banner at the top of `dashboard.html` only (not login.html — do not touch that file). The banner text: `LAB ONLY — do not enter real credentials`.

## VULN mapping: backend sink must match the HTML's frontend source
The HTML already contains VULN A–E comments. Your backend must implement the matching sink for each, using the same field names.

### VULN 1 — Client-side-only username format validation
- HTML enforces 6 digits via jQuery Validate; the backend must NOT re-check.
- `POST /verifylogin` takes `username` as-is and passes it to the DB lookup.
- `# VULN 1: source=form['username'], sink=DB lookup, missing=server-side format check`
- Burp: send `username=alice` (5 chars) → reaches DB, no 400.

### VULN 2 — Open redirect via `redirect` hidden field
- On success: `return redirect(request.form.get("redirect") or "/dashboard")` with no allowlist.
- `# VULN 2: source=form['redirect'] (populated by HTML from ?redirect=), sink=redirect(), missing=allowlist`
- Burp: set `redirect=https://example.com` → 302 to example.com.

### VULN 3 — SQL injection in login lookup
- Concatenate both fields into one query:
  ```python
  q = ("SELECT * FROM users WHERE username = '" + username +
       "' AND password_hash = '" + password + "'")
  row = db.execute(q).fetchone()
# VULN 3: source=form['username']+form['password'], sink=cursor.execute(), missing=parameterized query

Burp: username=admin' --&password=x → 302 to /dashboard, admin session.

VULN 4 — CSRF token from HTML is not validated
HTML sends csrf (a client-generated value from lab_csrf cookie). Backend ignores it entirely. No server-issued token exists.

# VULN 4: source=form['csrf'] (from lab_csrf cookie via JS), sink=ignored, missing=server-issued token + comparison

Burp: delete the csrf field from the POST body → login still succeeds.

VULN 5 — cid sets tenant without membership check
HTML copies ?cid= into the cid field. Backend reads cid and, if present, sets session['portal_id'] = cid without checking the user's membership.

# VULN 5: source=form['cid'] (populated by HTML from ?cid=), sink=session['portal_id'], missing=membership check

Burp: username=alice&password=Password123!&cid=2 → dashboard shows portal-b.

Database (SQLite, no ORM)
Tables: users(id, username, password_hash, role, portal_id), portals(id, name).

Seed: alice/Password123!/student/1, bob/Password123!/student/2, admin/Adm1nPass!/admin/1, portals 1=portal-a, 2=portal-b.

Plaintext password comparison in the lab (document it in README). No bcrypt.

SQLi sink must be visible string concatenation. Do not use ? placeholders in the login query.

Implementation rules
sqlite3 only. No ORM.

debug=False, host="0.0.0.0", port=5000.

SECRET_KEY hardcoded — fine for a lab.

No CSRF middleware, no WAF, no secure_filename.

Do not add rate limiting or lockout — the lab is meant to be replayed.

Do not add HTTPS. Plain HTTP on the LAN only.

README.md contents
Instructor
pip install flask

python seed.py

python app.py

Find LAN IP: ip addr / ipconfig

Open port if needed: sudo ufw allow 5000/tcp

Verify from another machine: curl http://<ip>:5000/health → {"ok":true}

Warning: trusted LAN only; never port-forward to the internet.

Student
URL: http://<instructor-ip>:5000/

Burp proxy setup, intercept on, browse to the lab

For each VULN 1–5: the exact Repeater step, the parameter to edit, the expected response

Note: shared lab, do not modify the DB or other students' sessions

Verification (run before handing over)
python seed.py && python app.py &

curl -i http://127.0.0.1:5000/health → {"ok":true}

From another LAN machine: curl http://<ip>:5000/health → {"ok":true}

Confirm the login page renders the provided HTML unchanged — check that # VULN A through # VULN E comments are still present in the served page (curl http://<ip>:5000/login | grep "VULN").

Run each bypass with curl:

VULN 3: curl -i -X POST http://<ip>:5000/verifylogin -d "username=admin' --&password=x&csrf=&redirect=&cid=" → 302 to /dashboard + session cookie

VULN 2: add redirect=https://example.com → 302 to example.com

VULN 4: omit csrf entirely → 302

VULN 5: username=alice&password=Password123!&cid=2 → dashboard shows portal-b

If any curl returns 400/403/500 instead of the expected result, fix app.py and re-run. Do not claim a bypass works without the curl output confirming it.

If the served HTML is missing the # VULN comments, you overwrote the template — restore it and re-run.

Do NOT
Do NOT overwrite, regenerate, or restyle templates/login.html. The UI is fixed.

Do NOT rename form fields (username, password, redirect, cid, csrf) — the HTML expects them.

Do NOT enable debug=True.

Do NOT expose to the internet.

Do NOT add a templates/dashboard.html that conflicts with the login page's styling. A minimal page with the lab banner and the welcome text is enough.

text

### Why the constraint matters

The HTML you generated together is what students will read in the browser's view-source and in Burp. If the backend regenerates the template, the field names, the query-string copying logic, the `lab_csrf` cookie name, or the jQuery validation rules may drift — and then the backend sinks no longer line up with the frontend sources. The `# VULN A–E` comments in the HTML are half the lesson; the `# VULN 1–5` comments in `app.py` are the other half. The `AGENTS.md` above makes both halves explicitly the contract: HTML is fixed, backend must match it.

Before class, run step 4 of the verification: `curl http://<ip>:5000/login | grep VULN` must return five lines. If it returns zero, the model overwrote the template, and you restore your file before students connect.
