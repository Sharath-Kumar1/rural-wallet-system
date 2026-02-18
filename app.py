import os
import uuid
import bcrypt
import mysql.connector
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from twilio.rest import Client
from functools import wraps

app = Flask(__name__)
CORS(app)

# =========================
# DATABASE CONNECTION
# =========================
def get_db():
    return mysql.connector.connect(
        host=os.environ.get("DB_HOST"),
        user=os.environ.get("DB_USER"),
        password=os.environ.get("DB_PASSWORD"),
        database=os.environ.get("DB_NAME"),
        port=int(os.environ.get("DB_PORT"))
    )

# =========================
# TWILIO CONFIG
# =========================
TWILIO_SID = os.environ.get("TWILIO_SID")
TWILIO_AUTH = os.environ.get("TWILIO_AUTH")
TWILIO_NUMBER = os.environ.get("TWILIO_NUMBER")

twilio_client = Client(TWILIO_SID, TWILIO_AUTH)

def send_sms(to_number, message):
    try:
        twilio_client.messages.create(
            body=message,
            from_=TWILIO_NUMBER,
            to=to_number
        )
    except Exception as e:
        print("SMS Error:", e)

# =========================
# ADMIN SECURITY
# =========================
ADMIN_PASSWORD = "admin123"

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        password = request.headers.get("Admin-Password")
        if password != ADMIN_PASSWORD:
            return jsonify({"message": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated

# =========================
# HOME ROUTE
# =========================
@app.route("/")
def home():
    return render_template("index.html")

# =========================
# REGISTER
# =========================
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()

    name = data.get("name")
    email = data.get("email")
    phone = data.get("phone")
    gender = data.get("gender")
    pin = data.get("pin")

    if not all([name, email, phone, gender, pin]):
        return jsonify({"message": "All fields required"}), 400

    user_id = str(uuid.uuid4())[:8]
    hashed_pin = bcrypt.hashpw(pin.encode("utf-8"), bcrypt.gensalt())

    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        INSERT INTO users (user_id, name, email, phone, gender, pin_hash, balance)
        VALUES (%s,%s,%s,%s,%s,%s,%s)
    """, (user_id, name, email, phone, gender, hashed_pin, 0))

    db.commit()
    cursor.close()
    db.close()

    send_sms(phone, f"Welcome {name}! Your Wallet ID is {user_id}")

    return jsonify({"user_id": user_id})

# =========================
# ADD MONEY
# =========================
@app.route("/add_money", methods=["POST"])
def add_money():
    data = request.get_json()

    user_id = data.get("user_id")
    amount = float(data.get("amount"))

    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT phone FROM users WHERE user_id=%s", (user_id,))
    result = cursor.fetchone()

    if not result:
        return jsonify({"message": "User not found"}), 404

    phone = result[0]

    cursor.execute(
        "UPDATE users SET balance = balance + %s WHERE user_id=%s",
        (amount, user_id)
    )

    cursor.execute(
        "INSERT INTO transactions (user_id, amount, type) VALUES (%s,%s,%s)",
        (user_id, amount, "deposit")
    )

    db.commit()
    cursor.close()
    db.close()

    send_sms(phone, f"₹{amount} deposited successfully.")

    return jsonify({"message": "Money Added"})

# =========================
# WITHDRAW
# =========================
@app.route("/withdraw", methods=["POST"])
def withdraw():
    data = request.get_json()

    user_id = data.get("user_id")
    amount = float(data.get("amount"))
    pin = data.get("pin")

    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT balance, pin_hash, phone FROM users WHERE user_id=%s", (user_id,))
    result = cursor.fetchone()

    if not result:
        return jsonify({"message": "User not found"}), 404

    balance, stored_hash, phone = result

    if not bcrypt.checkpw(pin.encode("utf-8"), stored_hash):
        return jsonify({"message": "Invalid PIN"}), 400

    if balance < amount:
        return jsonify({"message": "Insufficient Balance"}), 400

    cursor.execute(
        "UPDATE users SET balance = balance - %s WHERE user_id=%s",
        (amount, user_id)
    )

    cursor.execute(
        "INSERT INTO transactions (user_id, amount, type) VALUES (%s,%s,%s)",
        (user_id, amount, "withdraw")
    )

    db.commit()
    cursor.close()
    db.close()

    send_sms(phone, f"₹{amount} withdrawn successfully.")

    return jsonify({"message": "Withdrawal Successful"})

# =========================
# BALANCE
# =========================
@app.route("/balance/<user_id>", methods=["GET"])
def balance(user_id):
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT balance FROM users WHERE user_id=%s", (user_id,))
    result = cursor.fetchone()

    cursor.close()
    db.close()

    if result:
        return jsonify({"balance": float(result[0])})

    return jsonify({"message": "User not found"}), 404

# =========================
# ADMIN USERS
# =========================
@app.route("/admin/users", methods=["GET"])
@admin_required
def admin_users():
    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT user_id, name, email, phone, gender, balance
        FROM users
    """)
    users = cursor.fetchall()

    cursor.close()
    db.close()

    result = []
    for u in users:
        result.append({
            "user_id": u[0],
            "name": u[1],
            "email": u[2],
            "phone": u[3],
            "gender": u[4],
            "balance": float(u[5])
        })

    return jsonify(result)

# =========================
# ADMIN TRANSACTIONS
# =========================
@app.route("/admin/transactions", methods=["GET"])
@admin_required
def admin_transactions():
    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT user_id, amount, type, timestamp
        FROM transactions
        ORDER BY timestamp DESC
    """)
    txns = cursor.fetchall()

    cursor.close()
    db.close()

    result = []
    for t in txns:
        result.append({
            "user_id": t[0],
            "amount": float(t[1]),
            "type": t[2],
            "timestamp": str(t[3])
        })

    return jsonify(result)

# =========================
# RUN APP
# =========================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
