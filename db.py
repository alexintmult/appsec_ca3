"""Database helpers and seed data for the Threadline clothing store."""
import hashlib
import os
import sqlite3

from flask import current_app, g

import security

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def get_db():
    """Return a per-request SQLite connection."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def init_db(seed=True):
    """Create all tables from schema.sql and optionally load demo data."""
    db = get_db()
    with open(os.path.join(BASE_DIR, "schema.sql"), encoding="utf-8") as f:
        db.executescript(f.read())
    if seed:
        seed_db(db)
    db.commit()


# ---------------------------------------------------------------- seed data
# All data below is synthetic, as required by the brief.

SEED_USERS = [
    # email, password, full name, address, phone, role
    ("admin@threadline.test", "Admin123!", "Store Admin", "1 Admin Way, Dublin", "01 555 0000", "admin"),
    ("alice@threadline.test", "Alice123!", "Alice Murphy", "12 Grafton St, Dublin 2", "087 111 2222", "customer"),
    ("bob@threadline.test", "Bob123!", "Bob Kelly", "45 Patrick St, Cork", "086 333 4444", "customer"),
]

SEED_PRODUCTS = [
    # name, description, category, price, sizes, stock, colour
    ("Classic White Tee", "Heavyweight organic cotton crew-neck t-shirt.", "Tops", 19.99, "XS,S,M,L,XL", 120, "#e9e4da"),
    ("Charcoal Hoodie", "Brushed-back fleece hoodie with kangaroo pocket.", "Tops", 54.00, "S,M,L,XL", 60, "#3a3a3c"),
    ("Striped Breton Top", "Long-sleeve navy and cream striped jersey.", "Tops", 39.50, "XS,S,M,L", 45, "#2b3f63"),
    ("Selvedge Denim Jeans", "Straight-leg raw selvedge denim, 14oz.", "Bottoms", 89.00, "28,30,32,34,36", 40, "#273a5a"),
    ("Olive Chinos", "Slim-fit stretch cotton chinos.", "Bottoms", 49.00, "28,30,32,34,36", 70, "#6b6b3f"),
    ("Pleated Midi Skirt", "Flowing satin-finish pleated skirt.", "Bottoms", 59.00, "XS,S,M,L", 35, "#b0574a"),
    ("Waxed Field Jacket", "Water-resistant waxed cotton with cord collar.", "Jackets", 179.00, "S,M,L,XL", 20, "#4d4a2f"),
    ("Wool Overcoat", "Single-breasted overcoat in Irish wool blend.", "Jackets", 249.00, "S,M,L,XL", 15, "#7a6a58"),
    ("Lightweight Rain Shell", "Packable waterproof shell with taped seams.", "Jackets", 95.00, "S,M,L,XL", 50, "#c79a3a"),
    ("Aran Knit Jumper", "Hand-finished cable-knit jumper.", "Knitwear", 119.00, "S,M,L,XL", 25, "#d8cfbd"),
    ("Merino Crew Sweater", "Fine-gauge merino wool, machine washable.", "Knitwear", 79.00, "S,M,L,XL", 55, "#8e3b46"),
    ("Canvas Tote Bag", "Heavy canvas tote with inner pocket.", "Accessories", 24.00, "One Size", 200, "#c9b994"),
    ("Ribbed Beanie", "Soft ribbed beanie in recycled wool.", "Accessories", 18.00, "One Size", 150, "#3f6b5c"),
]

# SEC-03: seed cards are stored the same way as user-entered ones - the number
# is encrypted and the CVV is discarded (there is no CVV column any more).
SEED_CARDS = [
    # user email, cardholder, number, exp month, exp year, nickname, default
    ("alice@threadline.test", "Alice Murphy", "4242424242424242", 8, 2028, "Personal Visa", 1),
    ("bob@threadline.test", "Bob Kelly", "5555555555554444", 3, 2029, "Work Mastercard", 1),
]


def seed_db(db):
    for email, pw, name, addr, phone, role in SEED_USERS:
        db.execute(
            "INSERT INTO users (email, password_hash, full_name, address, phone, role) VALUES (?, ?, ?, ?, ?, ?)",
            (email, hash_password(pw), name, addr, phone, role),
        )
    for p in SEED_PRODUCTS:
        db.execute(
            "INSERT INTO products (name, description, category, price, sizes, stock, colour) VALUES (?, ?, ?, ?, ?, ?, ?)",
            p,
        )
    for email, holder, num, mm, yy, nick, default in SEED_CARDS:
        uid = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()["id"]
        db.execute(
            "INSERT INTO cards (user_id, cardholder, number_enc, card_last4, brand, expiry_month, expiry_year, nickname, is_default) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (uid, holder, security.encrypt_number(num), security.last4(num), security.card_brand(num), mm, yy, nick, default),
        )
    # One past order for Alice so My Account > Orders isn't empty
    alice = db.execute("SELECT id, address FROM users WHERE email = 'alice@threadline.test'").fetchone()
    cur = db.execute(
        "INSERT INTO orders (user_id, card_id, card_last4, shipping_address, total, status) VALUES (?, 1, '4242', ?, 73.99, 'Delivered')",
        (alice["id"], alice["address"]),
    )
    db.execute(
        "INSERT INTO order_items (order_id, product_id, name, size, quantity, unit_price) VALUES (?, 1, 'Classic White Tee', 'M', 1, 19.99)",
        (cur.lastrowid,),
    )
    db.execute(
        "INSERT INTO order_items (order_id, product_id, name, size, quantity, unit_price) VALUES (?, 2, 'Charcoal Hoodie', 'M', 1, 54.00)",
        (cur.lastrowid,),
    )
    db.execute(
        "INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (1, ?, 5, 'Great fit and really soft.')",
        (alice["id"],),
    )
