-- Threadline clothing store - database schema (v0 baseline)
-- SQLite dialect. Kept close to standard SQL so it can be ported to MySQL later.

DROP TABLE IF EXISTS reviews;
DROP TABLE IF EXISTS order_items;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS cards;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    full_name     TEXT    NOT NULL,
    address       TEXT    DEFAULT '',
    phone         TEXT    DEFAULT '',
    role          TEXT    NOT NULL DEFAULT 'customer',   -- 'customer' | 'admin'
    created_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE products (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    category    TEXT    NOT NULL,                        -- e.g. 'Tops', 'Jackets'
    price       REAL    NOT NULL,
    sizes       TEXT    NOT NULL DEFAULT 'S,M,L',        -- comma-separated
    stock       INTEGER NOT NULL DEFAULT 0,
    colour      TEXT    NOT NULL DEFAULT '#888888',      -- hex colour used for the product tile
    created_at  TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Saved payment cards (My Account > Payment cards)
CREATE TABLE cards (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cardholder   TEXT    NOT NULL,
    card_number  TEXT    NOT NULL,
    expiry_month INTEGER NOT NULL,
    expiry_year  INTEGER NOT NULL,
    cvv          TEXT    NOT NULL,
    nickname     TEXT    DEFAULT '',
    is_default   INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE orders (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL REFERENCES users(id),
    card_id          INTEGER REFERENCES cards(id) ON DELETE SET NULL,
    card_last4       TEXT    NOT NULL,
    shipping_address TEXT    NOT NULL,
    total            REAL    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'Pending',  -- Pending | Shipped | Delivered | Cancelled
    created_at       TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE order_items (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id   INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
    name       TEXT    NOT NULL,
    size       TEXT    NOT NULL,
    quantity   INTEGER NOT NULL,
    unit_price REAL    NOT NULL
);

CREATE TABLE reviews (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rating     INTEGER NOT NULL,
    comment    TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);
