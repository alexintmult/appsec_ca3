"""
Functional + security tests for Threadline.

v1 note: a valid CSRF token is now required on every POST (SEC-04). The post()
helper below injects the current token the same way a rendered page would supply
it, so the functional tests keep exercising real behaviour. The SEC-03 / SEC-04
sections at the bottom test the new security controls directly.

Run from the project root:   python -m pytest -v
"""
import os
import re
import secrets
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app  # noqa: E402

ALICE = ("alice@threadline.test", "Alice123!")
BOB = ("bob@threadline.test", "Bob123!")
ADMIN = ("admin@threadline.test", "Admin123!")


@pytest.fixture
def app():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.remove(path)
    application = create_app({"TESTING": True, "DATABASE": path})
    yield application
    os.remove(path)


@pytest.fixture
def client(app):
    return app.test_client()


def post(client, url, data=None, **kwargs):
    """POST with a valid CSRF token, mimicking a browser that rendered the form."""
    data = dict(data or {})
    with client.session_transaction() as sess:
        token = sess.get("csrf_token")
        if not token:
            token = secrets.token_hex(16)
            sess["csrf_token"] = token
    data.setdefault("csrf_token", token)
    return client.post(url, data=data, **kwargs)


def login(client, creds):
    return post(client, "/login", data={"email": creds[0], "password": creds[1]}, follow_redirects=True)


# ------------------------------------------------------------------ storefront
def test_home_and_shop_pages_load(client):
    assert client.get("/").status_code == 200
    r = client.get("/shop")
    assert r.status_code == 200
    assert b"Classic White Tee" in r.data


def test_search_and_category_filter(client):
    r = client.get("/shop?q=denim")
    assert b"Selvedge Denim Jeans" in r.data
    assert b"Classic White Tee" not in r.data
    r = client.get("/shop?category=Jackets")
    assert b"Wool Overcoat" in r.data
    assert b"Olive Chinos" not in r.data


def test_product_page_and_404(client):
    assert b"Charcoal Hoodie" in client.get("/product/2").data
    assert client.get("/product/9999").status_code == 404


# ------------------------------------------------------------------------ auth
def test_register_then_login(client):
    r = post(client, "/register", data={
        "full_name": "Test User", "email": "new@threadline.test",
        "password": "Passw0rd!", "confirm": "Passw0rd!"}, follow_redirects=True)
    assert b"Account created" in r.data
    r = login(client, ("new@threadline.test", "Passw0rd!"))
    assert b"Welcome back, Test" in r.data


def test_register_duplicate_email_rejected(client):
    r = post(client, "/register", data={
        "full_name": "Dup", "email": ALICE[0], "password": "x", "confirm": "x"})
    assert b"already exists" in r.data


def test_login_wrong_password(client):
    r = login(client, (ALICE[0], "wrong"))
    assert b"Invalid email or password" in r.data  # SEC-01: generic message


def test_logout(client):
    login(client, ALICE)
    post(client, "/logout")
    r = client.get("/account")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_account_requires_login(client):
    for url in ["/account", "/account/cards", "/account/orders", "/checkout"]:
        r = client.get(url)
        assert r.status_code == 302, url
        assert "/login" in r.headers["Location"]


# ------------------------------------------------------------- payment cards
def test_saved_card_is_masked_in_ui(client):
    login(client, ALICE)
    r = client.get("/account/cards")
    assert b"4242" in r.data
    assert b"4242424242424242" not in r.data  # only last 4 shown


def test_add_edit_delete_card(client):
    login(client, ALICE)
    r = post(client, "/account/cards/new", data={
        "cardholder": "Alice Murphy", "card_number": "5555 5555 5555 4444",
        "expiry_month": "12", "expiry_year": "2030", "cvv": "999", "nickname": "Spare"},
        follow_redirects=True)
    assert b"Card saved" in r.data and b"Spare" in r.data

    # edit WITHOUT re-entering the number (blank keeps the stored encrypted PAN)
    r = post(client, "/account/cards/3/edit", data={
        "cardholder": "Alice M", "card_number": "",
        "expiry_month": "1", "expiry_year": "2031", "cvv": "", "nickname": "Renamed"},
        follow_redirects=True)
    assert b"Card updated" in r.data and b"Renamed" in r.data

    post(client, "/account/cards/3/default")
    r = post(client, "/account/cards/3/delete", follow_redirects=True)
    assert b"Card removed" in r.data and b"Renamed" not in r.data


def test_card_validation(client):
    login(client, ALICE)
    r = post(client, "/account/cards/new", data={
        "cardholder": "A", "card_number": "abcd", "expiry_month": "1",
        "expiry_year": "2030", "cvv": "123"})
    assert b"12-19 digits" in r.data


def test_user_cannot_edit_or_delete_another_users_card(client):
    login(client, ALICE)  # card 2 belongs to Bob
    assert client.get("/account/cards/2/edit").status_code == 404
    post(client, "/account/cards/2/delete")
    post(client, "/logout")
    login(client, BOB)
    assert b"Work Mastercard" in client.get("/account/cards").data


# ------------------------------------------------------------ cart & checkout
def test_cart_add_update_remove(client):
    post(client, "/cart/add/1", data={"size": "M", "qty": "2"})
    r = client.get("/cart")
    assert b"Classic White Tee" in r.data and b"39.98" in r.data
    post(client, "/cart/update", data={"qty_1|M": "3"})
    assert b"59.97" in client.get("/cart").data
    post(client, "/cart/remove", data={"key": "1|M"})
    assert b"Your bag is empty" in client.get("/cart").data


def test_checkout_creates_order_and_reduces_stock(client, app):
    login(client, ALICE)
    post(client, "/cart/add/4", data={"size": "32", "qty": "1"})
    r = post(client, "/checkout", data={"card_id": "1", "address": "12 Grafton St"}, follow_redirects=True)
    assert b"placed" in r.data and b"Selvedge Denim Jeans" in r.data
    with app.app_context():
        from db import get_db
        assert get_db().execute("SELECT stock FROM products WHERE id = 4").fetchone()[0] == 39


def test_checkout_rejects_other_users_card(client):
    login(client, ALICE)
    post(client, "/cart/add/1", data={"size": "M", "qty": "1"})
    r = post(client, "/checkout", data={"card_id": "2", "address": "x"}, follow_redirects=True)
    assert b"choose a saved card" in r.data


def test_cancel_pending_order(client):
    login(client, ALICE)
    post(client, "/cart/add/1", data={"size": "M", "qty": "1"})
    post(client, "/checkout", data={"card_id": "1", "address": "x"})
    r = post(client, "/account/orders/2/cancel", follow_redirects=True)
    assert b"cancelled" in r.data


# ------------------------------------------------------------------- profile
def test_update_profile_and_change_password(client):
    login(client, ALICE)
    r = post(client, "/account/profile", data={"full_name": "Alice Q Murphy", "phone": "1", "address": "New"},
             follow_redirects=True)
    assert b"Profile updated" in r.data
    r = post(client, "/account/password", data={"current": ALICE[1], "new": "NewPass1!", "confirm": "NewPass1!"},
             follow_redirects=True)
    assert b"Password changed" in r.data
    post(client, "/logout")
    assert b"Welcome back" in login(client, (ALICE[0], "NewPass1!")).data


# ---------------------------------------------------------------------- reviews
def test_post_and_delete_review(client):
    login(client, BOB)
    r = post(client, "/product/3", data={"rating": "4", "comment": "Nice stripes"}, follow_redirects=True)
    assert b"Nice stripes" in r.data
    r = post(client, "/reviews/2/delete", follow_redirects=True)
    assert b"Nice stripes" not in r.data


def test_cannot_delete_someone_elses_review(client):
    login(client, BOB)  # review 1 belongs to Alice
    assert post(client, "/reviews/1/delete").status_code == 403


# ------------------------------------------------------------------------ admin
def test_customer_blocked_from_admin(client):
    login(client, ALICE)
    for url in ["/admin", "/admin/products", "/admin/orders", "/admin/users"]:
        assert client.get(url).status_code == 403, url


def test_admin_pages_load(client):
    login(client, ADMIN)
    for url in ["/admin", "/admin/products", "/admin/products/new", "/admin/orders", "/admin/users"]:
        assert client.get(url).status_code == 200, url


def test_admin_product_crud(client):
    login(client, ADMIN)
    r = post(client, "/admin/products/new", data={
        "name": "Linen Shirt", "description": "Breezy", "category": "Tops",
        "price": "45", "stock": "10", "sizes": "S,M", "colour": "#aabbcc"}, follow_redirects=True)
    assert b"Linen Shirt" in r.data
    r = post(client, "/admin/products/14/edit", data={
        "name": "Linen Shirt II", "description": "Breezy", "category": "Tops",
        "price": "49", "stock": "10", "sizes": "S,M", "colour": "#aabbcc"}, follow_redirects=True)
    assert b"Linen Shirt II" in r.data
    r = post(client, "/admin/products/14/delete", follow_redirects=True)
    assert b"Linen Shirt II" not in r.data


def test_admin_update_order_status_and_role(client):
    login(client, ADMIN)
    r = post(client, "/admin/orders/1/status", data={"status": "Shipped"}, follow_redirects=True)
    assert b"set to Shipped" in r.data
    r = post(client, "/admin/users/3/role", data={"role": "admin"}, follow_redirects=True)
    assert b"Role updated" in r.data


# ===========================================================================
# SEC-03  Card data protection (encryption at rest, no CVV, last-4 only)
# ===========================================================================
def test_sec03_card_number_encrypted_in_db(client, app):
    """The raw PAN must not appear anywhere in the stored database bytes."""
    login(client, ALICE)
    post(client, "/account/cards/new", data={
        "cardholder": "Alice Murphy", "card_number": "4000123412341234",
        "expiry_month": "6", "expiry_year": "2030", "cvv": "321", "nickname": "Test"})
    with app.app_context():
        from db import get_db
        row = get_db().execute("SELECT number_enc, card_last4 FROM cards ORDER BY id DESC LIMIT 1").fetchone()
    assert row["number_enc"] != "4000123412341234"      # not plaintext
    assert "4000123412341234" not in row["number_enc"]   # PAN not embedded
    assert row["card_last4"] == "1234"                   # last 4 kept for display
    # and the raw file on disk must not contain the PAN
    with open(app.config["DATABASE"], "rb") as f:
        assert b"4000123412341234" not in f.read()


def test_sec03_cvv_column_removed(client, app):
    """CVV must never be stored - the column should not exist."""
    with app.app_context():
        from db import get_db
        cols = [r["name"] for r in get_db().execute("PRAGMA table_info(cards)").fetchall()]
    assert "cvv" not in cols
    assert "card_number" not in cols  # old plaintext column gone too
    assert "number_enc" in cols and "card_last4" in cols


def test_sec03_edit_form_never_exposes_full_pan(client):
    login(client, ALICE)
    r = client.get("/account/cards/1/edit")
    assert r.status_code == 200
    assert b"4242424242424242" not in r.data   # full PAN never rendered
    assert b"4242" in r.data                    # last 4 shown instead


def test_sec03_encrypted_value_decrypts_back(app):
    """Round-trip check: the stored token decrypts to the original number."""
    with app.app_context():
        import security
        from db import get_db
        enc = get_db().execute("SELECT number_enc FROM cards WHERE id = 1").fetchone()["number_enc"]
        assert security.decrypt_number(enc) == "4242424242424242"


# ===========================================================================
# SEC-04  Session management & CSRF
# ===========================================================================
def test_sec04_secret_key_not_hardcoded(app):
    assert app.config["SECRET_KEY"] not in ("dev-secret-key", "", None)
    assert len(app.config["SECRET_KEY"]) >= 32


def test_sec04_session_cookie_flags(client):
    """Session cookie must carry HttpOnly, SameSite and Secure."""
    r = login(client, ALICE)
    cookies = "; ".join(h for k, h in r.headers if k == "Set-Cookie")
    # fall back to the login response that set the cookie
    set_cookie = [h for k, h in login(client, ALICE).headers if k == "Set-Cookie"]
    blob = " ".join(set_cookie).lower()
    assert "httponly" in blob
    assert "samesite" in blob
    assert "secure" in blob


def test_sec04_logout_is_post_only(client):
    login(client, ALICE)
    assert client.get("/logout").status_code == 405   # GET no longer allowed
    assert post(client, "/logout").status_code == 302  # POST works


def test_sec04_logout_clears_whole_session(client):
    login(client, ALICE)
    post(client, "/cart/add/1", data={"size": "M", "qty": "1"})
    post(client, "/logout")
    with client.session_transaction() as sess:
        assert "user_id" not in sess and "role" not in sess and "cart" not in sess


def test_sec04_post_without_csrf_token_rejected(client):
    """Negative test: a state-changing POST with no token is blocked;
    the same request with the token succeeds."""
    login(client, ALICE)
    with client.session_transaction() as sess:
        sess["csrf_token"] = "known-token-123"
    bad = client.post("/account/profile", data={"full_name": "Hacker", "address": "", "phone": ""})
    assert bad.status_code == 400
    good = client.post("/account/profile",
                       data={"full_name": "Alice", "address": "", "phone": "", "csrf_token": "known-token-123"},
                       follow_redirects=True)
    assert good.status_code == 200


def test_sec04_forged_token_rejected(client):
    login(client, ALICE)
    with client.session_transaction() as sess:
        sess["csrf_token"] = "real-token"
    r = client.post("/account/cards/1/delete", data={"csrf_token": "WRONG"})
    assert r.status_code == 400


# ===========================================================================
# SEC-01  Authentication - brute-force protection
# ===========================================================================
def test_sec01_generic_message_for_unknown_and_wrong(client):
    """Same message whether the email is unknown or the password is wrong."""
    r1 = login(client, ("nobody@threadline.test", "x"))
    r2 = login(client, (ALICE[0], "wrongpass"))
    assert b"Invalid email or password" in r1.data
    assert b"Invalid email or password" in r2.data


def test_sec01_account_locks_after_repeated_failures(client, app):
    max_fails = app.config["LOGIN_MAX_FAILS"]
    for _ in range(max_fails):
        login(client, (ALICE[0], "wrongpass"))
    # account is now locked: even the CORRECT password is refused
    r = login(client, ALICE)
    assert b"locked" in r.data.lower()
    assert b"Welcome back" not in r.data
    with app.app_context():
        from db import get_db
        row = get_db().execute("SELECT failed_attempts, locked_until FROM users WHERE email = ?", (ALICE[0],)).fetchone()
        assert row["failed_attempts"] >= max_fails
        assert row["locked_until"] is not None


def test_sec01_counter_resets_on_success(client, app):
    login(client, (ALICE[0], "wrongpass"))
    login(client, (ALICE[0], "wrongpass"))
    r = login(client, ALICE)  # correct, before lockout threshold
    assert b"Welcome back" in r.data
    with app.app_context():
        from db import get_db
        assert get_db().execute("SELECT failed_attempts FROM users WHERE email = ?", (ALICE[0],)).fetchone()[0] == 0


def test_sec01_account_pages_require_login(client):
    for url in ["/account", "/account/cards", "/account/orders", "/account/profile"]:
        r = client.get(url)
        assert r.status_code == 302 and "/login" in r.headers["Location"], url


# ===========================================================================
# SEC-02  Authorisation - admin area restricted (checked live from the DB)
# ===========================================================================
def test_sec02_customer_denied_admin_pages_and_actions(client):
    login(client, ALICE)
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/users").status_code == 403
    # a customer cannot perform an admin ACTION either
    r = post(client, "/admin/products/1/delete")
    assert r.status_code == 403


def test_sec02_demoted_admin_denied_immediately(client, app):
    """A user demoted from admin loses access on the very next request,
    without logging out (role is read live from the DB, not the session)."""
    login(client, ADMIN)
    assert client.get("/admin").status_code == 200
    with app.app_context():
        from db import get_db
        db = get_db()
        db.execute("UPDATE users SET role = 'customer' WHERE email = ?", (ADMIN[0],))
        db.commit()
    assert client.get("/admin").status_code == 403  # same session, now denied


def test_sec02_anonymous_redirected_from_admin(client):
    r = client.get("/admin")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
