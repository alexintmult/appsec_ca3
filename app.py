"""
Threadline - a simple online clothing store (v0 baseline).

v0 = functional AI-generated application BEFORE dedicated security hardening.
See README.md > "Known gaps in v0" for the list of things deliberately left
for the v1 security work.

Run:   python app.py          (creates threadline.db with demo data on first run)
Reset: flask --app app init-db
"""
import os
from datetime import date
from functools import wraps

from flask import (
    Flask, abort, flash, g, redirect, render_template, request, session, url_for,
)

import db as database
from db import get_db, hash_password

CATEGORIES = ["Tops", "Bottoms", "Jackets", "Knitwear", "Accessories"]
ORDER_STATUSES = ["Pending", "Shipped", "Delivered", "Cancelled"]


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY="dev-secret-key",
        DATABASE=os.path.join(app.root_path, "threadline.db"),
    )
    if test_config:
        app.config.update(test_config)

    app.teardown_appcontext(database.close_db)

    @app.cli.command("init-db")
    def init_db_command():
        """Drop and recreate all tables, then load demo data."""
        database.init_db()
        print("Initialised the database with demo data.")

    # Create the DB automatically the first time the app starts
    if not os.path.exists(app.config["DATABASE"]):
        with app.app_context():
            database.init_db()

    register_helpers(app)
    register_routes(app)
    return app


# ===================================================================== helpers
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def card_brand(number):
    n = number or ""
    if n.startswith("4"):
        return "Visa"
    if n[:2] in {"51", "52", "53", "54", "55"} or n[:4].isdigit() and 2221 <= int(n[:4] or 0) <= 2720:
        return "Mastercard"
    if n[:2] in {"34", "37"}:
        return "Amex"
    return "Card"


def get_cart():
    return session.setdefault("cart", {})


def cart_lines():
    """Expand the session cart into product rows with line totals."""
    cart = get_cart()
    lines, total = [], 0.0
    if not cart:
        return lines, total
    db = get_db()
    for key, qty in cart.items():
        pid, size = key.split("|", 1)
        p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if p is None:
            continue
        line_total = p["price"] * qty
        total += line_total
        lines.append({"key": key, "product": p, "size": size, "qty": qty, "line_total": line_total})
    return lines, round(total, 2)


def register_helpers(app):
    @app.before_request
    def load_user():
        uid = session.get("user_id")
        g.user = None
        if uid is not None:
            g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    @app.context_processor
    def inject_globals():
        cart = session.get("cart", {})
        return {
            "cart_count": sum(cart.values()),
            "categories": CATEGORIES,
            "card_brand": card_brand,
        }

    @app.template_filter("money")
    def money(value):
        return f"€{value:,.2f}"

    @app.template_filter("mask")
    def mask(number):
        return "•••• " + (number or "")[-4:]

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, message="You don't have permission to view this page."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, message="We couldn't find that page."), 404


# ====================================================================== routes
def register_routes(app):

    # ------------------------------------------------------------ storefront
    @app.route("/")
    def index():
        products = get_db().execute("SELECT * FROM products ORDER BY created_at DESC, id DESC LIMIT 8").fetchall()
        return render_template("shop/index.html", products=products)

    @app.route("/shop")
    def shop():
        q = request.args.get("q", "").strip()
        category = request.args.get("category", "")
        sql, params = "SELECT * FROM products WHERE 1=1", []
        if q:
            sql += " AND (name LIKE ? OR description LIKE ?)"
            params += [f"%{q}%", f"%{q}%"]
        if category:
            sql += " AND category = ?"
            params.append(category)
        sql += " ORDER BY name"
        products = get_db().execute(sql, params).fetchall()
        return render_template("shop/shop.html", products=products, q=q, category=category)

    @app.route("/product/<int:pid>", methods=["GET", "POST"])
    def product(pid):
        db = get_db()
        p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if p is None:
            abort(404)
        if request.method == "POST":  # add a review
            if g.user is None:
                return redirect(url_for("login", next=request.path))
            rating = request.form.get("rating", "5")
            comment = request.form.get("comment", "").strip()
            if not comment:
                flash("Please write a comment.", "danger")
            else:
                db.execute(
                    "INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (?, ?, ?, ?)",
                    (pid, g.user["id"], int(rating), comment),
                )
                db.commit()
                flash("Thanks for your review!", "success")
            return redirect(url_for("product", pid=pid))
        reviews = db.execute(
            "SELECT r.*, u.full_name FROM reviews r JOIN users u ON u.id = r.user_id "
            "WHERE r.product_id = ? ORDER BY r.created_at DESC, r.id DESC",
            (pid,),
        ).fetchall()
        return render_template("shop/product.html", p=p, reviews=reviews)

    @app.route("/reviews/<int:rid>/delete", methods=["POST"])
    @login_required
    def delete_review(rid):
        db = get_db()
        r = db.execute("SELECT * FROM reviews WHERE id = ?", (rid,)).fetchone()
        if r is None:
            abort(404)
        if r["user_id"] != g.user["id"] and g.user["role"] != "admin":
            abort(403)
        db.execute("DELETE FROM reviews WHERE id = ?", (rid,))
        db.commit()
        flash("Review deleted.", "info")
        return redirect(url_for("product", pid=r["product_id"]))

    # ------------------------------------------------------------------ auth
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            name = request.form.get("full_name", "").strip()
            pw = request.form.get("password", "")
            confirm = request.form.get("confirm", "")
            db = get_db()
            error = None
            if not email or not name or not pw:
                error = "All fields are required."
            elif pw != confirm:
                error = "Passwords do not match."
            elif db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                error = "An account with that email already exists."
            if error:
                flash(error, "danger")
                return render_template("register.html", email=email, full_name=name)
            db.execute(
                "INSERT INTO users (email, password_hash, full_name) VALUES (?, ?, ?)",
                (email, hash_password(pw), name),
            )
            db.commit()
            flash("Account created - please log in.", "success")
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if user is None:
                flash("No account found with that email.", "danger")
            elif user["password_hash"] != hash_password(pw):
                flash("Incorrect password.", "danger")
            else:
                cart = session.get("cart", {})
                session["user_id"] = user["id"]
                session["role"] = user["role"]
                session["cart"] = cart
                flash(f"Welcome back, {user['full_name'].split()[0]}!", "success")
                return redirect(request.args.get("next") or url_for("index"))
            return render_template("login.html", email=email)
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.pop("user_id", None)
        session.pop("role", None)
        flash("You have been logged out.", "info")
        return redirect(url_for("index"))

    # ------------------------------------------------------------------ cart
    @app.route("/cart")
    def cart():
        lines, total = cart_lines()
        return render_template("shop/cart.html", lines=lines, total=total)

    @app.route("/cart/add/<int:pid>", methods=["POST"])
    def cart_add(pid):
        p = get_db().execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if p is None:
            abort(404)
        size = request.form.get("size") or p["sizes"].split(",")[0]
        qty = max(1, int(request.form.get("qty", 1) or 1))
        cart = get_cart()
        key = f"{pid}|{size}"
        cart[key] = cart.get(key, 0) + qty
        session.modified = True
        flash(f"Added {p['name']} ({size}) to your bag.", "success")
        return redirect(request.referrer or url_for("cart"))

    @app.route("/cart/update", methods=["POST"])
    def cart_update():
        cart = get_cart()
        for key in list(cart.keys()):
            val = request.form.get(f"qty_{key}")
            if val is not None:
                qty = int(val or 0)
                if qty <= 0:
                    cart.pop(key)
                else:
                    cart[key] = qty
        session.modified = True
        return redirect(url_for("cart"))

    @app.route("/cart/remove", methods=["POST"])
    def cart_remove():
        get_cart().pop(request.form.get("key", ""), None)
        session.modified = True
        return redirect(url_for("cart"))

    @app.route("/checkout", methods=["GET", "POST"])
    @login_required
    def checkout():
        db = get_db()
        lines, total = cart_lines()
        if not lines:
            flash("Your bag is empty.", "warning")
            return redirect(url_for("shop"))
        cards = db.execute(
            "SELECT * FROM cards WHERE user_id = ? ORDER BY is_default DESC, id", (g.user["id"],)
        ).fetchall()
        if request.method == "POST":
            card_id = request.form.get("card_id")
            address = request.form.get("address", "").strip()
            card = db.execute("SELECT * FROM cards WHERE id = ? AND user_id = ?", (card_id, g.user["id"])).fetchone()
            if card is None:
                flash("Please choose a saved card (add one in My Account).", "danger")
            elif not address:
                flash("Please enter a shipping address.", "danger")
            else:
                for line in lines:
                    if line["qty"] > line["product"]["stock"]:
                        flash(f"Sorry, only {line['product']['stock']} of {line['product']['name']} left.", "danger")
                        return redirect(url_for("cart"))
                cur = db.execute(
                    "INSERT INTO orders (user_id, card_id, card_last4, shipping_address, total) VALUES (?, ?, ?, ?, ?)",
                    (g.user["id"], card["id"], card["card_number"][-4:], address, total),
                )
                oid = cur.lastrowid
                for line in lines:
                    p = line["product"]
                    db.execute(
                        "INSERT INTO order_items (order_id, product_id, name, size, quantity, unit_price) VALUES (?, ?, ?, ?, ?, ?)",
                        (oid, p["id"], p["name"], line["size"], line["qty"], p["price"]),
                    )
                    db.execute("UPDATE products SET stock = stock - ? WHERE id = ?", (line["qty"], p["id"]))
                db.commit()
                session["cart"] = {}
                flash(f"Order #{oid} placed - thank you!", "success")
                return redirect(url_for("order_detail", oid=oid))
        return render_template("shop/checkout.html", lines=lines, total=total, cards=cards)

    # ------------------------------------------------------------ my account
    @app.route("/account")
    @login_required
    def account():
        db = get_db()
        orders = db.execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 3", (g.user["id"],)
        ).fetchall()
        card_count = db.execute("SELECT COUNT(*) FROM cards WHERE user_id = ?", (g.user["id"],)).fetchone()[0]
        return render_template("account/overview.html", orders=orders, card_count=card_count)

    @app.route("/account/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        if request.method == "POST":
            db = get_db()
            db.execute(
                "UPDATE users SET full_name = ?, address = ?, phone = ? WHERE id = ?",
                (
                    request.form.get("full_name", "").strip() or g.user["full_name"],
                    request.form.get("address", "").strip(),
                    request.form.get("phone", "").strip(),
                    g.user["id"],
                ),
            )
            db.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))
        return render_template("account/profile.html")

    @app.route("/account/password", methods=["POST"])
    @login_required
    def change_password():
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        if hash_password(current) != g.user["password_hash"]:
            flash("Current password is incorrect.", "danger")
        elif not new or new != request.form.get("confirm", ""):
            flash("New passwords do not match.", "danger")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new), g.user["id"]))
            db.commit()
            flash("Password changed.", "success")
        return redirect(url_for("profile"))

    @app.route("/account/delete", methods=["POST"])
    @login_required
    def delete_account():
        db = get_db()
        if g.user["role"] == "admin":
            flash("Admin accounts can't be self-deleted.", "warning")
            return redirect(url_for("profile"))
        db.execute("DELETE FROM reviews WHERE user_id = ?", (g.user["id"],))
        db.execute("DELETE FROM cards WHERE user_id = ?", (g.user["id"],))
        db.execute("DELETE FROM users WHERE id = ?", (g.user["id"],))
        db.commit()
        session.clear()
        flash("Your account has been deleted.", "info")
        return redirect(url_for("index"))

    # Payment cards ---------------------------------------------------------
    @app.route("/account/cards")
    @login_required
    def cards():
        rows = get_db().execute(
            "SELECT * FROM cards WHERE user_id = ? ORDER BY is_default DESC, id", (g.user["id"],)
        ).fetchall()
        return render_template("account/cards.html", cards=rows)

    def _read_card_form():
        f = request.form
        data = {
            "cardholder": f.get("cardholder", "").strip(),
            "card_number": f.get("card_number", "").replace(" ", "").replace("-", ""),
            "expiry_month": f.get("expiry_month", ""),
            "expiry_year": f.get("expiry_year", ""),
            "cvv": f.get("cvv", "").strip(),
            "nickname": f.get("nickname", "").strip(),
        }
        if not all([data["cardholder"], data["card_number"], data["expiry_month"], data["expiry_year"], data["cvv"]]):
            return data, "Please fill in all card fields."
        if not data["card_number"].isdigit():
            return data, "Card number must contain digits only."
        try:
            data["expiry_month"] = int(data["expiry_month"])
            data["expiry_year"] = int(data["expiry_year"])
        except ValueError:
            return data, "Invalid expiry date."
        return data, None

    @app.route("/account/cards/new", methods=["GET", "POST"])
    @login_required
    def card_new():
        if request.method == "POST":
            data, error = _read_card_form()
            if error:
                flash(error, "danger")
                return render_template("account/card_form.html", card=data, years=_years())
            db = get_db()
            has_cards = db.execute("SELECT COUNT(*) FROM cards WHERE user_id = ?", (g.user["id"],)).fetchone()[0]
            db.execute(
                "INSERT INTO cards (user_id, cardholder, card_number, expiry_month, expiry_year, cvv, nickname, is_default) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (g.user["id"], data["cardholder"], data["card_number"], data["expiry_month"],
                 data["expiry_year"], data["cvv"], data["nickname"], 0 if has_cards else 1),
            )
            db.commit()
            flash("Card saved.", "success")
            return redirect(url_for("cards"))
        return render_template("account/card_form.html", card=None, years=_years())

    @app.route("/account/cards/<int:cid>/edit", methods=["GET", "POST"])
    @login_required
    def card_edit(cid):
        db = get_db()
        card = db.execute("SELECT * FROM cards WHERE id = ? AND user_id = ?", (cid, g.user["id"])).fetchone()
        if card is None:
            abort(404)
        if request.method == "POST":
            data, error = _read_card_form()
            if error:
                flash(error, "danger")
                return render_template("account/card_form.html", card=data, years=_years(), cid=cid)
            db.execute(
                "UPDATE cards SET cardholder = ?, card_number = ?, expiry_month = ?, expiry_year = ?, cvv = ?, nickname = ? "
                "WHERE id = ? AND user_id = ?",
                (data["cardholder"], data["card_number"], data["expiry_month"], data["expiry_year"],
                 data["cvv"], data["nickname"], cid, g.user["id"]),
            )
            db.commit()
            flash("Card updated.", "success")
            return redirect(url_for("cards"))
        return render_template("account/card_form.html", card=card, years=_years(), cid=cid)

    @app.route("/account/cards/<int:cid>/default", methods=["POST"])
    @login_required
    def card_default(cid):
        db = get_db()
        db.execute("UPDATE cards SET is_default = 0 WHERE user_id = ?", (g.user["id"],))
        db.execute("UPDATE cards SET is_default = 1 WHERE id = ? AND user_id = ?", (cid, g.user["id"]))
        db.commit()
        return redirect(url_for("cards"))

    @app.route("/account/cards/<int:cid>/delete", methods=["POST"])
    @login_required
    def card_delete(cid):
        db = get_db()
        db.execute("DELETE FROM cards WHERE id = ? AND user_id = ?", (cid, g.user["id"]))
        db.commit()
        flash("Card removed.", "info")
        return redirect(url_for("cards"))

    # Orders ----------------------------------------------------------------
    @app.route("/account/orders")
    @login_required
    def orders():
        rows = get_db().execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC, id DESC", (g.user["id"],)
        ).fetchall()
        return render_template("account/orders.html", orders=rows)

    @app.route("/account/orders/<int:oid>")
    @login_required
    def order_detail(oid):
        db = get_db()
        order = db.execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()
        if order is None:
            abort(404)
        items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (oid,)).fetchall()
        return render_template("account/order_detail.html", order=order, items=items)

    @app.route("/account/orders/<int:oid>/cancel", methods=["POST"])
    @login_required
    def order_cancel(oid):
        db = get_db()
        order = db.execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (oid, g.user["id"])).fetchone()
        if order is None:
            abort(404)
        if order["status"] != "Pending":
            flash("Only pending orders can be cancelled.", "warning")
        else:
            db.execute("UPDATE orders SET status = 'Cancelled' WHERE id = ?", (oid,))
            for item in db.execute("SELECT * FROM order_items WHERE order_id = ?", (oid,)).fetchall():
                db.execute("UPDATE products SET stock = stock + ? WHERE id = ?", (item["quantity"], item["product_id"]))
            db.commit()
            flash(f"Order #{oid} cancelled.", "info")
        return redirect(url_for("order_detail", oid=oid))

    # ----------------------------------------------------------------- admin
    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        db = get_db()
        stats = {
            "products": db.execute("SELECT COUNT(*) FROM products").fetchone()[0],
            "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
            "revenue": db.execute("SELECT COALESCE(SUM(total), 0) FROM orders WHERE status != 'Cancelled'").fetchone()[0],
            "low_stock": db.execute("SELECT * FROM products WHERE stock < 20 ORDER BY stock").fetchall(),
        }
        recent = db.execute(
            "SELECT o.*, u.email FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.created_at DESC, o.id DESC LIMIT 5"
        ).fetchall()
        return render_template("admin/dashboard.html", stats=stats, recent=recent)

    @app.route("/admin/products")
    @admin_required
    def admin_products():
        rows = get_db().execute("SELECT * FROM products ORDER BY category, name").fetchall()
        return render_template("admin/products.html", products=rows)

    def _read_product_form():
        f = request.form
        try:
            data = {
                "name": f.get("name", "").strip(),
                "description": f.get("description", "").strip(),
                "category": f.get("category", "Tops"),
                "price": float(f.get("price", 0)),
                "sizes": f.get("sizes", "").strip() or "One Size",
                "stock": int(f.get("stock", 0)),
                "colour": f.get("colour", "#888888"),
            }
        except ValueError:
            return None, "Price and stock must be numbers."
        if not data["name"]:
            return data, "Name is required."
        return data, None

    @app.route("/admin/products/new", methods=["GET", "POST"])
    @admin_required
    def admin_product_new():
        if request.method == "POST":
            data, error = _read_product_form()
            if error:
                flash(error, "danger")
                return render_template("admin/product_form.html", p=data or request.form)
            db = get_db()
            db.execute(
                "INSERT INTO products (name, description, category, price, sizes, stock, colour) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (data["name"], data["description"], data["category"], data["price"], data["sizes"], data["stock"], data["colour"]),
            )
            db.commit()
            flash("Product created.", "success")
            return redirect(url_for("admin_products"))
        return render_template("admin/product_form.html", p=None)

    @app.route("/admin/products/<int:pid>/edit", methods=["GET", "POST"])
    @admin_required
    def admin_product_edit(pid):
        db = get_db()
        p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if p is None:
            abort(404)
        if request.method == "POST":
            data, error = _read_product_form()
            if error:
                flash(error, "danger")
                return render_template("admin/product_form.html", p=p)
            db.execute(
                "UPDATE products SET name = ?, description = ?, category = ?, price = ?, sizes = ?, stock = ?, colour = ? WHERE id = ?",
                (data["name"], data["description"], data["category"], data["price"], data["sizes"], data["stock"], data["colour"], pid),
            )
            db.commit()
            flash("Product updated.", "success")
            return redirect(url_for("admin_products"))
        return render_template("admin/product_form.html", p=p)

    @app.route("/admin/products/<int:pid>/delete", methods=["POST"])
    @admin_required
    def admin_product_delete(pid):
        db = get_db()
        db.execute("DELETE FROM products WHERE id = ?", (pid,))
        db.commit()
        flash("Product deleted.", "info")
        return redirect(url_for("admin_products"))

    @app.route("/admin/orders")
    @admin_required
    def admin_orders():
        rows = get_db().execute(
            "SELECT o.*, u.email, u.full_name FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.created_at DESC, o.id DESC"
        ).fetchall()
        return render_template("admin/orders.html", orders=rows, statuses=ORDER_STATUSES)

    @app.route("/admin/orders/<int:oid>/status", methods=["POST"])
    @admin_required
    def admin_order_status(oid):
        status = request.form.get("status")
        if status in ORDER_STATUSES:
            db = get_db()
            db.execute("UPDATE orders SET status = ? WHERE id = ?", (status, oid))
            db.commit()
            flash(f"Order #{oid} set to {status}.", "success")
        return redirect(url_for("admin_orders"))

    @app.route("/admin/users")
    @admin_required
    def admin_users():
        rows = get_db().execute(
            "SELECT u.*, (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS order_count FROM users u ORDER BY u.id"
        ).fetchall()
        return render_template("admin/users.html", users=rows)

    @app.route("/admin/users/<int:uid>/role", methods=["POST"])
    @admin_required
    def admin_user_role(uid):
        role = request.form.get("role")
        if role in ("customer", "admin") and uid != g.user["id"]:
            db = get_db()
            db.execute("UPDATE users SET role = ? WHERE id = ?", (role, uid))
            db.commit()
            flash("Role updated.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:uid>/delete", methods=["POST"])
    @admin_required
    def admin_user_delete(uid):
        if uid == g.user["id"]:
            flash("You can't delete your own account here.", "warning")
            return redirect(url_for("admin_users"))
        db = get_db()
        if db.execute("SELECT COUNT(*) FROM orders WHERE user_id = ?", (uid,)).fetchone()[0]:
            flash("User has orders and can't be deleted.", "warning")
            return redirect(url_for("admin_users"))
        db.execute("DELETE FROM users WHERE id = ?", (uid,))
        db.commit()
        flash("User deleted.", "info")
        return redirect(url_for("admin_users"))


def _years():
    y = date.today().year
    return list(range(y, y + 11))


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
