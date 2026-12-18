from flask import Flask, render_template, request
import sqlite3
import os

app = Flask(__name__)
# VULNERABILITY 1: Hardcoded secret
app.secret_key = "super-secret-spice-123"

DB_PATH = os.path.join(os.path.dirname(__file__), "restaurant.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            email TEXT NOT NULL,
            guests INTEGER NOT NULL,
            booking_date TEXT NOT NULL,
            notes TEXT
        )
    ''')
    c.execute("SELECT COUNT(*) FROM bookings")
    if c.fetchone()[0] == 0:
        sample_data = [
            ("Rohan Sharma", "+91-9876543210", "rohan.s@gmail.com", 4, "2026-12-20", "Anniversary table"),
            ("Ananya Nair", "+91-9123456780", "ananya.nair@outlook.com", 2, "2026-12-21", "Window seat, vegan"),
            ("Vikram Patel", "+91-9988776655", "vikram.p@company.in", 6, "2026-12-22", "Corporate dinner - VIP"),
            ("Meera Rao", "+91-9001122334", "meera.rao@yahoo.com", 3, "2026-12-23", "Birthday cake surprise")
        ]
        c.executemany(
            "INSERT INTO bookings (customer_name, phone, email, guests, booking_date, notes) VALUES (?, ?, ?, ?, ?, ?)",
            sample_data
        )
    conn.commit()
    conn.close()

@app.route("/", methods=["GET"])
def home():
    return render_template("home.html")

@app.route("/reserve", methods=["GET", "POST"])
def reserve():
    message = None
    if request.method == "POST":
        name = request.form.get("name")
        phone = request.form.get("phone")
        email = request.form.get("email")
        guests = request.form.get("guests")
        date = request.form.get("date")
        notes = request.form.get("notes", "")

        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(
            "INSERT INTO bookings (customer_name, phone, email, guests, booking_date, notes) VALUES (?, ?, ?, ?, ?, ?)",
            (name, phone, email, guests, date, notes)
        )
        conn.commit()
        conn.close()
        message = f"Table reserved for {name} ({guests} guests) on {date}!"

    return render_template("index.html", message=message)

@app.route("/admin", methods=["GET"])
def admin():
    search = request.args.get("search", "")
    results = []
    error = None

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    try:
        if search:
            # VULNERABILITY 2: SQL Injection via string formatting
            query = f"SELECT id, customer_name, phone, email, guests, booking_date, notes FROM bookings WHERE customer_name = '{search}'"
            c.execute(query)
            results = c.fetchall()
    except Exception as e:
        error = str(e)
    finally:
        conn.close()

    return render_template("admin.html", results=results, search=search, error=error)

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)