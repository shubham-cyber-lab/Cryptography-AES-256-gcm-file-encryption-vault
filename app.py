import io
import os
from pathlib import Path
from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.utils import secure_filename

from crypto_engine import decrypt_bytes, encrypt_bytes
from models import FileOperation, User, db

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
INSTANCE_DIR = BASE_DIR / "instance"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, instance_path=str(INSTANCE_DIR), instance_relative_config=True)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "change-this-dev-key")
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{INSTANCE_DIR / 'app.db'}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB

db.init_app(app)


def get_or_create_default_user(username: str = "lab_operator") -> User:
    clean_name = (username or "lab_operator").strip()[:80] or "lab_operator"
    user = User.query.filter_by(username=clean_name).first()
    if not user:
        user = User(username=clean_name)
        db.session.add(user)
        db.session.commit()
    return user


def log_operation(
    user: User,
    operation: str,
    original_filename: str,
    output_filename: str,
    file_size_bytes: int,
    status: str,
    error_message: str | None = None,
) -> None:
    record = FileOperation(
        user_id=user.id,
        operation=operation,
        original_filename=original_filename,
        output_filename=output_filename,
        file_size_bytes=file_size_bytes,
        status=status,
        error_message=error_message,
    )
    db.session.add(record)
    db.session.commit()


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/encrypt", methods=["POST"])
def encrypt_file():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    operator = request.form.get("operator", "lab_operator")
    user = get_or_create_default_user(operator)

    if not uploaded or not uploaded.filename:
        flash("कृपया एन्क्रिप्ट करने के लिए कोई फ़ाइल चुनें।", "danger")
        return redirect(url_for("index"))

    original_name = secure_filename(uploaded.filename) or "uploaded_file"
    raw_bytes = uploaded.read()
    output_name = f"{original_name}.enc"

    if not password:
        log_operation(
            user, "encrypt", original_name, output_name, len(raw_bytes), "failed", "Empty password"
        )
        flash("पासवर्ड खाली नहीं हो सकता।", "danger")
        return redirect(url_for("index"))

    try:
        encrypted_blob = encrypt_bytes(raw_bytes, password)
        saved_enc_path = UPLOAD_DIR / output_name
        saved_enc_path.write_bytes(encrypted_blob)

        log_operation(
            user, "encrypt", original_name, output_name, len(encrypted_blob), "success"
        )
        return send_file(
            io.BytesIO(encrypted_blob),
            as_attachment=True,
            download_name=output_name,
            mimetype="application/octet-stream",
        )
    except Exception as exc:
        log_operation(
            user, "encrypt", original_name, output_name, len(raw_bytes), "failed", str(exc)
        )
        flash(f"एन्क्रिप्शन विफल: {exc}", "danger")
        return redirect(url_for("index"))


@app.route("/decrypt", methods=["POST"])
def decrypt_file():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    operator = request.form.get("operator", "lab_operator")
    user = get_or_create_default_user(operator)

    if not uploaded or not uploaded.filename:
        flash("कृपया डिक्रिप्ट करने के लिए `.enc` फ़ाइल चुनें।", "danger")
        return redirect(url_for("index"))

    original_name = secure_filename(uploaded.filename) or "encrypted.enc"
    enc_bytes = uploaded.read()
    output_name = original_name[:-4] if original_name.endswith(".enc") else f"decrypted_{original_name}"

    if not password:
        log_operation(
            user, "decrypt", original_name, output_name, len(enc_bytes), "failed", "Empty password"
        )
        flash("डिक्रिप्शन के लिए पासवर्ड ज़रूरी है।", "danger")
        return redirect(url_for("index"))

    try:
        plain_bytes = decrypt_bytes(enc_bytes, password)
        log_operation(
            user, "decrypt", original_name, output_name, len(plain_bytes), "success"
        )
        return send_file(
            io.BytesIO(plain_bytes),
            as_attachment=True,
            download_name=output_name,
            mimetype="application/octet-stream",
        )
    except Exception:
        log_operation(
            user,
            "decrypt",
            original_name,
            output_name,
            len(enc_bytes),
            "failed",
            "Invalid password or tampered ciphertext",
        )
        flash("डिक्रिप्शन विफल: ग़लत पासवर्ड या फ़ाइल से छेड़छाड़ हुई है।", "danger")
        return redirect(url_for("index"))


@app.route("/history", methods=["GET"])
def history():
    records = (
        FileOperation.query.order_by(FileOperation.created_at.desc())
        .limit(100)
        .all()
    )
    return render_template("history.html", records=records)


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
