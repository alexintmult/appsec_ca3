# Threadline — online clothing store (CA3 v0 baseline)

DFCS H4013 Application Security · CA3 Project · Group: Alex & Daniel

**v0 = AI-developed baseline**: a functional application generated with AI
*before* any dedicated security hardening. Security controls are added in **v1**
(AI-secured) and verified/remediated in **v2**.

| | |
|---|---|
| Language / framework | Python 3.10+ · Flask 3 · Jinja2 templates |
| Database | SQLite (relational SQL DB, file `threadline.db`, created automatically) |
| Front end | Server-rendered HTML + one CSS file (no JS framework) |
| Tests | pytest (23 functional tests) |
| AI provenance | Generated with Claude Opus 5.5 (Anthropic), 1 Dec 2026 — see `AI_USAGE.md` |

> **Why SQLite and not MySQL?** It is a full SQL database that ships with Python, so the
> app runs in VS Code with no database server to install. All queries are plain SQL in
> `app.py`/`db.py` and the schema is in `schema.sql`, so it can be ported to MySQL later if needed.

---

## 1. Run it in VS Code

```bash
# from the project folder (Terminal > New Terminal in VS Code)
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000**. The database is created and seeded on first run.

Or press **F5** in VS Code and pick **"Run Threadline (Flask)"** (config in `.vscode/launch.json`).

**Reset the database** (wipe and reload demo data): stop the app, delete `threadline.db`, start again —
or run `flask --app app init-db`.

## 2. Demo accounts (synthetic data)

| Role | Email | Password |
|---|---|---|
| Admin | admin@threadline.test | Admin123! |
| Customer | alice@threadline.test | Alice123! |
| Customer | bob@threadline.test | Bob123! |

Test cards already saved: Alice `4242 4242 4242 4242`, Bob `5555 5555 5555 4444`.
**Never enter a real card number.**

## 3. Run the tests

```bash
python -m pytest -v
```

Each test uses a fresh temporary database, so your `threadline.db` is never touched.

---

## 4. Features (brief: CRUD, layers, roles, auth, access control)

| Area | What it does | CRUD |
|---|---|---|
| Auth | Register, log in, log out (Flask cookie session) | C |
| Catalogue | Home, shop, search, category filter, product page | R |
| Reviews | Customers post reviews; delete own (admin can delete any) | C R D |
| Bag & checkout | Session cart, pay with a saved card, stock decremented | C R U D |
| **My Account** | Profile edit, change password, delete account | R U D |
| **Payment cards** | Add, list (masked), edit, set default, remove | C R U D |
| Orders | Order history, order detail, cancel pending order | C R U |
| **Admin** (role-protected) | Dashboard, product CRUD, all orders + status, user roles, delete users | C R U D |

**Roles:** `customer`, `admin`. **Access-controlled operations:** everything under `/admin/*`
(403 for customers), and cards/orders/reviews scoped to their owner.

### Routes

| Method | Path | Access |
|---|---|---|
| GET | `/`, `/shop`, `/product/<id>` | public |
| GET/POST | `/register`, `/login` · GET `/logout` | public |
| GET/POST | `/cart`, `/cart/add/<id>`, `/cart/update`, `/cart/remove` | public |
| GET/POST | `/checkout` | logged in |
| POST | `/product/<id>` (review), `/reviews/<id>/delete` | logged in |
| GET/POST | `/account`, `/account/profile`, `/account/password`, `/account/delete` | logged in |
| GET/POST | `/account/cards`, `/account/cards/new`, `/account/cards/<id>/edit`, `.../default`, `.../delete` | logged in (owner) |
| GET/POST | `/account/orders`, `/account/orders/<id>`, `/account/orders/<id>/cancel` | logged in |
| GET/POST | `/admin`, `/admin/products[...]`, `/admin/orders[...]`, `/admin/users[...]` | admin |

### Project structure

```
threadline/
├── app.py              # Flask app: config, helpers, all routes
├── db.py               # DB connection, init, seed data, password hashing
├── schema.sql          # Tables: users, products, cards, orders, order_items, reviews
├── requirements.txt
├── static/style.css
├── templates/          # Jinja2: base, shop/, account/, admin/
├── tests/test_app.py   # pytest functional tests
└── .vscode/launch.json # F5 run config
```

---

## 5. Known gaps in v0 (input for v1 security user stories)

v0 is intentionally a *pre-hardening* baseline, as the brief requires. The items below were
noted when the code was generated. They are **unverified AI observations**: your group still has to
confirm each one with your own tests before reporting it as a finding.

| # | Area | Gap in v0 | Where |
|---|---|---|---|
| G1 | Data protection | Full card number **and CVV** stored in plaintext in `cards` (PCI DSS forbids storing CVV); edit form pre-fills full PAN + CVV | `schema.sql`, `card_form.html` |
| G2 | Authentication | Passwords hashed with **unsalted SHA-256** (fast hash, no salt) | `db.py: hash_password` |
| G3 | Authentication | No password policy, no rate limiting or lockout on login | `app.py: login, register` |
| G4 | Authentication | User enumeration: "No account found" vs "Incorrect password"; register says email exists | `app.py: login, register` |
| G5 | Authorisation | **IDOR**: `/account/orders/<id>` has no ownership check — any logged-in user can read any order (address, card last 4) | `app.py: order_detail` |
| G6 | Authorisation | Role cached in the session at login: a demoted admin keeps admin access until they log out | `app.py: admin_required` |
| G7 | Session | Hard-coded `SECRET_KEY`; no idle timeout; no `Secure`/`SameSite=Strict` cookie settings; logout doesn't clear the whole session | `app.py: create_app, logout` |
| G8 | CSRF | No CSRF tokens on any POST form; logout is a GET | all forms |
| G9 | Input handling | Minimal validation: no Luhn/length check, expired cards accepted, review rating unbounded, `int()` on bad input → 500 error | `app.py` |
| G10 | Redirects | Open redirect via unvalidated `?next=` after login | `app.py: login` |
| G11 | Error handling / config | `debug=True` exposes the Werkzeug debugger and stack traces | `app.py` (bottom) |
| G12 | HTTP headers | No CSP, X-Frame-Options, X-Content-Type-Options, HSTS | — |
| G13 | Logging | No security/audit logging (logins, failed logins, admin actions) | — |

Things that **look** handled in v0 and are good candidates for *negative tests*: SQL injection
(all queries are parameterised), stored XSS in reviews (Jinja2 autoescaping), card edit/delete
scoped to the owner, `/admin/*` returning 403 for customers.

---

## 6. Git: versions as branches (as the brief prefers)

```bash
git checkout v0        # this baseline
# later:
git checkout -b v1 v0  # AI-secured version
git checkout -b v2 v1  # verified / remediated version
```

Push to GitHub (create an empty repo first, no README):

```bash
git remote add origin https://github.com/<your-account>/threadline.git
git push -u origin main v0
git push origin --tags
```

Compare versions on GitHub: *Pull requests → New pull request → base: v0, compare: v1*.
