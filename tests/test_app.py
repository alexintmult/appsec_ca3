"""
Functional tests for the Threadline v0 baseline.

Run from the project root:   python -m pytest -v

Each test gets a fresh temporary database seeded with the demo data,
so tests never touch threadline.db.
"""
import os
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
    os.remove(path)  # create_app() initialises the DB when the file doesn't exist
    application = create_app({"TESTING": True, "DATABASE": path})
    yield application
    os.remove(path)


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, creds):
    return client.post("/login", data={"email": creds[0], "password": creds[1]}, follow_redirects=True)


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
    r = client.post("/register", data={
        "full_name": "Test User", "email": "new@threadline.test",
        "password": "Passw0rd!", "confirm": "Passw0rd!"}, follow_redirects=True)
    assert b"Account created" in r.data
    r = login(client, ("new@threadline.test", "Passw0rd!"))
    assert b"Welcome back, Test" in r.data


def test_register_duplicate_email_rejected(client):
    r = client.post("/register", data={
        "full_name": "Dup", "email": ALICE[0], "password": "x", "confirm": "x"})
    assert b"already exists" in r.data


def test_login_wrong_password(client):
    r = login(client, (ALICE[0], "wrong"))
    assert b"Incorrect password" in r.data


def test_logout(client):
    login(client, ALICE)
    client.get("/logout")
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
    r = client.post("/account/cards/new", data={
        "cardholder": "Alice Murphy", "card_number": "5555 5555 5555 4444",
        "expiry_month": "12", "expiry_year": "2030", "cvv": "999", "nickname": "Spare"},
        follow_redirects=True)
    assert b"Card saved" in r.data and b"Spare" in r.data

    # find new card id (seed cards are 1 and 2)
    r = client.post("/account/cards/3/edit", data={
        "cardholder": "Alice M", "card_number": "5555555555554444",
        "expiry_month": "1", "expiry_year": "2031", "cvv": "111", "nickname": "Renamed"},
        follow_redirects=True)
    assert b"Card updated" in r.data and b"Renamed" in r.data

    client.post("/account/cards/3/default")
    r = client.post("/account/cards/3/delete", follow_redirects=True)
    assert b"Card removed" in r.data and b"Renamed" not in r.data


def test_card_validation(client):
    login(client, ALICE)
    r = client.post("/account/cards/new", data={
        "cardholder": "A", "card_number": "abcd", "expiry_month": "1", "expiry_year": "2030", "cvv": "1"})
    assert b"digits only" in r.data


def test_user_cannot_edit_or_delete_another_users_card(client):
    login(client, ALICE)  # card 2 belongs to Bob
    assert client.get("/account/cards/2/edit").status_code == 404
    client.post("/account/cards/2/delete")
    client.get("/logout")
    login(client, BOB)
    assert b"Work Mastercard" in client.get("/account/cards").data


# ------------------------------------------------------------ cart & checkout
def test_cart_add_update_remove(client):
    client.post("/cart/add/1", data={"size": "M", "qty": "2"})
    r = client.get("/cart")
    assert b"Classic White Tee" in r.data and b"39.98" in r.data
    client.post("/cart/update", data={"qty_1|M": "3"})
    assert b"59.97" in client.get("/cart").data
    client.post("/cart/remove", data={"key": "1|M"})
    assert b"Your bag is empty" in client.get("/cart").data


def test_checkout_creates_order_and_reduces_stock(client, app):
    login(client, ALICE)
    client.post("/cart/add/4", data={"size": "32", "qty": "1"})
    r = client.post("/checkout", data={"card_id": "1", "address": "12 Grafton St"}, follow_redirects=True)
    assert b"placed" in r.data and b"Selvedge Denim Jeans" in r.data
    with app.app_context():
        from db import get_db
        assert get_db().execute("SELECT stock FROM products WHERE id = 4").fetchone()[0] == 39


def test_checkout_rejects_other_users_card(client):
    login(client, ALICE)
    client.post("/cart/add/1", data={"size": "M", "qty": "1"})
    r = client.post("/checkout", data={"card_id": "2", "address": "x"}, follow_redirects=True)
    assert b"choose a saved card" in r.data


def test_cancel_pending_order(client):
    login(client, ALICE)
    client.post("/cart/add/1", data={"size": "M", "qty": "1"})
    client.post("/checkout", data={"card_id": "1", "address": "x"})
    r = client.post("/account/orders/2/cancel", follow_redirects=True)
    assert b"cancelled" in r.data


# ------------------------------------------------------------------- profile
def test_update_profile_and_change_password(client):
    login(client, ALICE)
    r = client.post("/account/profile", data={"full_name": "Alice Q Murphy", "phone": "1", "address": "New"},
                    follow_redirects=True)
    assert b"Profile updated" in r.data
    r = client.post("/account/password", data={"current": ALICE[1], "new": "NewPass1!", "confirm": "NewPass1!"},
                    follow_redirects=True)
    assert b"Password changed" in r.data
    client.get("/logout")
    assert b"Welcome back" in login(client, (ALICE[0], "NewPass1!")).data


# ---------------------------------------------------------------------- reviews
def test_post_and_delete_review(client):
    login(client, BOB)
    r = client.post("/product/3", data={"rating": "4", "comment": "Nice stripes"}, follow_redirects=True)
    assert b"Nice stripes" in r.data
    r = client.post("/reviews/2/delete", follow_redirects=True)
    assert b"Nice stripes" not in r.data


def test_cannot_delete_someone_elses_review(client):
    login(client, BOB)  # review 1 belongs to Alice
    assert client.post("/reviews/1/delete").status_code == 403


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
    r = client.post("/admin/products/new", data={
        "name": "Linen Shirt", "description": "Breezy", "category": "Tops",
        "price": "45", "stock": "10", "sizes": "S,M", "colour": "#aabbcc"}, follow_redirects=True)
    assert b"Linen Shirt" in r.data
    r = client.post("/admin/products/14/edit", data={
        "name": "Linen Shirt II", "description": "Breezy", "category": "Tops",
        "price": "49", "stock": "10", "sizes": "S,M", "colour": "#aabbcc"}, follow_redirects=True)
    assert b"Linen Shirt II" in r.data
    r = client.post("/admin/products/14/delete", follow_redirects=True)
    assert b"Linen Shirt II" not in r.data


def test_admin_update_order_status_and_role(client):
    login(client, ADMIN)
    r = client.post("/admin/orders/1/status", data={"status": "Shipped"}, follow_redirects=True)
    assert b"set to Shipped" in r.data
    r = client.post("/admin/users/3/role", data={"role": "admin"}, follow_redirects=True)
    assert b"Role updated" in r.data
