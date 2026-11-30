from flask import Flask, render_template, request, redirect, session, send_from_directory
from flask_mail import Mail, Message

import os
import uuid
import random
import time
import sqlite3

from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

from modules.rbac import login_required, role_required, roles_required
from modules.audit import log_action

app = Flask(__name__)

app.config["MAIL_SERVER"] = "127.0.0.1"
app.config["MAIL_PORT"] = 1025
app.config["MAIL_USE_TLS"] = False
app.config["MAIL_USE_SSL"] = False
app.config["MAIL_USERNAME"] = None
app.config["MAIL_PASSWORD"] = None
app.config["MAIL_DEFAULT_SENDER"] = "security@secureplatform.local"

mail = Mail(app)

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY environment variable is not configured")

DATABASE = "database/secure_platform.db"
UPLOAD_FOLDER = "uploads"
OTP_EXPIRY = 300
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def generate_otp():
    return str(random.randint(100000, 999999))

def send_otp_email(recipient, otp):
    msg = Message(
        subject="Secure Platform - Login OTP",
        recipients=[recipient],
        body=f"""Your Secure Platform verification code is: {otp}

This code will expire in 5 minutes.

If you did not request this code, you can ignore this email.
"""
    )

    mail.send(msg)

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form["name"]
        email = request.form["email"]
        password = request.form["password"]

        password_hash = generate_password_hash(password)

        conn = get_db()

        try:
            conn.execute(
                """
                INSERT INTO users
                (name, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (name, email, password_hash)
            )

            conn.commit()
            message = "Registration successful! You can now login."

        except sqlite3.IntegrityError:
            message = "Email already registered!"

        conn.close()

        return message

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        # OTP verification
        if "otp" in request.form:

            entered_otp = request.form["otp"]

            if "pending_user_id" not in session:
                return render_template(
                    "login.html",
                    error="Please login again."
                )

            # Check OTP expiry
            if time.time() - session["otp_created"] > OTP_EXPIRY:

                log_action(
                    session.get("pending_user_id"),
                    "EXPIRED_MFA",
                    "OTP expired",
                    request.remote_addr
                )

                session.pop("otp", None)
                session.pop("otp_created", None)
                session.pop("pending_user_id", None)

                return render_template(
                    "login.html",
                    error="OTP expired. Please login again."
                )

            # Check OTP
            if entered_otp == session.get("otp"):

                user_id = session["pending_user_id"]

                conn = get_db()

                user = conn.execute(
                    "SELECT * FROM users WHERE id = ?",
                    (user_id,)
                ).fetchone()

                conn.close()

                if not user:
                    session.clear()
                    return render_template(
                        "login.html",
                        error="User not found!"
                    )

                session["user_id"] = user["id"]
                session["user_name"] = user["name"]
                session["role"] = user["role"]

                log_action(
                    user["id"],
                    "LOGIN",
                    "User logged in successfully",
                    request.remote_addr
                )

                session.pop("otp", None)
                session.pop("otp_created", None)
                session.pop("pending_user_id", None)

                return redirect("/dashboard")

            # Invalid OTP
            log_action(
                session.get("pending_user_id"),
                "FAILED_MFA",
                "Invalid OTP entered",
                request.remote_addr
            )

            return render_template(
                "login.html",
                show_otp=True,
                error="Invalid OTP!"
            )
        # Normal email/password login
        email = request.form["email"]
        password = request.form["password"]

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            # Only normal users require MFA
            if user["role"] == "user":

                otp = generate_otp()

                session["pending_user_id"] = user["id"]
                session["otp"] = otp
                session["otp_created"] = time.time()

                try:
                     send_otp_email(user["email"], otp)
                except Exception as e:
                     print("OTP email error:", e)

                     return render_template(
                         "login.html",
                         error="Could not send OTP email. Please try again."
    )


                return render_template(
                    "login.html",
                    show_otp=True
                )

            # Admin and Manager login normally
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["role"] = user["role"]

            log_action(
                user["id"],
                "LOGIN",
                "User logged in successfully",
                request.remote_addr
            )

            return redirect("/dashboard")

        log_action(
            user["id"] if user else None,
            "FAILED_LOGIN",
            "Invalid email or password",
            request.remote_addr
        )

        return render_template(
            "login.html",
            error="Invalid email or password!"
        )

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect("/login")

    team_members = []
    team_activity = []
    shared_assets = []

    conn = get_db()

    # ================= MANAGER DATA =================

    if session["role"] == "manager":

        # Get actual users
        team_members = conn.execute(
            """
            SELECT id, name, email, role
            FROM users
            WHERE role = 'user'
            """
        ).fetchall()

        # Get recent activity of team members
        team_activity = conn.execute(
            """
            SELECT audit_logs.*, users.name
            FROM audit_logs
            LEFT JOIN users
            ON audit_logs.user_id = users.id
            WHERE users.role = 'user'
            ORDER BY audit_logs.id DESC
            LIMIT 10
            """
        ).fetchall()


    # ================= USER SHARED FILES =================

    if session["role"] == "user":

        shared_assets = conn.execute(
            """
            SELECT
                assets.id,
                assets.filename,
                assets.size,
                assets.type,
                assets.created_at,
                asset_permissions.permission
            FROM asset_permissions
            JOIN assets
            ON asset_permissions.asset_id = assets.id
            WHERE asset_permissions.user_id = ?
            ORDER BY assets.id DESC
            """,
            (session["user_id"],)
        ).fetchall()


    conn.close()

    return render_template(
        "dashboard.html",
        team_members=team_members,
        team_activity=team_activity,
        shared_assets=shared_assets
    )

@app.route("/logout")
def logout():

    if "user_id" in session:

        log_action(
            session["user_id"],
            "LOGOUT",
            "User logged out",
            request.remote_addr
        )

    session.clear()

    return redirect("/login")

@app.route("/admin")
@role_required("admin")
def admin():

    conn = get_db()

    users = conn.execute(
        "SELECT id, name, email, role, created_at FROM users"
    ).fetchall()

    conn.close()

    return render_template(
        "admin.html",
        users=users
    )

@app.route("/user/assets/download/<int:asset_id>")
@role_required("user")
def user_download_asset(asset_id):

    conn = get_db()

    asset = conn.execute(
        """
        SELECT assets.*
        FROM assets
        JOIN asset_permissions
        ON assets.id = asset_permissions.asset_id
        WHERE assets.id = ?
        AND asset_permissions.user_id = ?
        AND asset_permissions.permission = 'download'
        """,
        (asset_id, session["user_id"])
    ).fetchone()

    if not asset:
        conn.close()

        log_action(
            session["user_id"],
            "UNAUTHORIZED_FILE_DOWNLOAD",
            f"User attempted to download asset ID {asset_id}",
            request.remote_addr
        )

        return "Access Denied: You do not have download permission.", 403

    conn.close()

    log_action(
        session["user_id"],
        "FILE_DOWNLOAD",
        f"Downloaded shared file: {asset['filename']}",
        request.remote_addr
    )

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        asset["stored_name"],
        as_attachment=True,
        download_name=asset["filename"]
    )

@app.route("/admin/users")
@role_required("admin")
def admin_users():

    conn = get_db()

    users = conn.execute(
        """
     
   SELECT id, name, email, role, created_at
        FROM users
        """
    ).fetchall()

    conn.close()

    return render_template(
        "users.html",
        users=users
    )

def calculate_security_score():

    score = 0

    # Password hashing implemented
    score += 20

    # Role-Based Access Control implemented
    score += 20

    # MFA implemented for normal users
    score += 20

    # Audit logging implemented
    score += 20

    # Protected digital assets implemented
    score += 20

    return score

@app.route("/security-dashboard")
@role_required("admin")
def security_dashboard():

    conn = get_db()

    total_users = conn.execute(
        "SELECT COUNT(*) AS count FROM users"
    ).fetchone()["count"]

    total_files = conn.execute(
        "SELECT COUNT(*) AS count FROM assets"
    ).fetchone()["count"]

    total_logs = conn.execute(
        "SELECT COUNT(*) AS count FROM audit_logs"
    ).fetchone()["count"]

    failed_logins = conn.execute(
        """
        SELECT COUNT(*) AS count
        FROM audit_logs
        WHERE action IN ('FAILED_LOGIN', 'FAILED_MFA')
        """
    ).fetchone()["count"]

    recent_logs = conn.execute(
        """
        SELECT audit_logs.*, users.name
        FROM audit_logs
        LEFT JOIN users
        ON audit_logs.user_id = users.id
        ORDER BY audit_logs.id DESC
        LIMIT 10
        """
    ).fetchall()

    conn.close()

    security_score = calculate_security_score()

    return render_template(
        "security_dashboard.html",
        total_users=total_users,
        total_files=total_files,
        total_logs=total_logs,
        failed_logins=failed_logins,
        recent_logs=recent_logs,
        security_score=security_score
    )

@app.route("/audit-logs")
@role_required("admin")
def audit_logs():

    conn = get_db()

    logs = conn.execute(
        """
        SELECT audit_logs.*, users.name
        FROM audit_logs
        LEFT JOIN users
        ON audit_logs.user_id = users.id
        ORDER BY audit_logs.id DESC
        """
    ).fetchall()

    conn.close()

    return render_template(
        "audit_logs.html",
        logs=logs
    ) 

@app.route("/admin/update-role", methods=["POST"])
@role_required("admin")
def update_role():
    user_id = request.form["user_id"]
    new_role = request.form["role"]

    allowed_roles = ["user", "manager", "admin"]

    if new_role not in allowed_roles:
        return "Invalid role!", 400

    conn = get_db()

    conn.execute(
        "UPDATE users SET role = ? WHERE id = ?",
        (new_role, user_id)
    )

    conn.commit()
    conn.close()

    return redirect("/admin")
@app.route("/admin/delete-user/<int:user_id>", methods=["POST"])
@role_required("admin")
def delete_user(user_id):

    conn = get_db()

    # 1. Prevent admin from deleting their own account
    if user_id == session["user_id"]:
        conn.close()
        return "You cannot delete your own account.", 400

    # 2. Get the user being deleted
    user = conn.execute(
        """
        SELECT id, name, email, role
        FROM users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    if not user:
        conn.close()
        return "User not found.", 404

    # 3. Get the current admin's ID
    admin_id = session["user_id"]

    # 4. Transfer files owned by the deleted user to the admin
    conn.execute(
        """
        UPDATE assets
        SET owner_id = ?
        WHERE owner_id = ?
        """,
        (admin_id, user_id)
    )

    # 5. Remove permissions given TO the deleted user
    conn.execute(
        """
        DELETE FROM asset_permissions
        WHERE user_id = ?
        """,
        (user_id,)
    )

    # 6. Preserve audit history
    # Remove the foreign-key reference but keep the log record.
    conn.execute(
        """
        UPDATE audit_logs
        SET user_id = NULL
        WHERE user_id = ?
        """,
        (user_id,)
    )

    # 7. Record the deletion in the audit log
    conn.execute(
        """
        INSERT INTO audit_logs
        (user_id, action, details, ip_address)
        VALUES (?, ?, ?, ?)
        """,
        (
            admin_id,
            "USER_DELETED",
            f"Deleted user: {user['name']} ({user['email']})",
            request.remote_addr
        )
    )

    # 8. Delete the user
    conn.execute(
        """
        DELETE FROM users
        WHERE id = ?
        """,
        (user_id,)
    )

    conn.commit()
    conn.close()

    return redirect("/admin")

@app.route("/assets")
@role_required("admin")
def assets():
    conn = get_db()

    assets = conn.execute(
        """
        SELECT * FROM assets
        WHERE owner_id = ?
        ORDER BY created_at DESC
        """,
        (session["user_id"],)
    ).fetchall()

    conn.close()

    return render_template("assets.html", assets=assets)

@app.route("/assets/upload", methods=["POST"])
@role_required("admin")
def upload_file():

    if "file" not in request.files:
        return "No file selected!", 400

    file = request.files["file"]

    if file.filename == "":
        return "No file selected!", 400

    original_name = secure_filename(file.filename)

    if not original_name:
        return "Invalid filename!", 400

    stored_name = str(uuid.uuid4()) + "_" + original_name

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        stored_name
    )

    file.save(file_path)

    file_size = os.path.getsize(file_path)
    file_type = file.content_type

    conn = get_db()

    conn.execute(
        """
        INSERT INTO assets
        (filename, stored_name, owner_id, size, type)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            original_name,
            stored_name,
            session["user_id"],
            file_size,
            file_type
        )
    )

    conn.commit()
    conn.close()

    log_action(
        session["user_id"],
        "FILE_UPLOAD",
        f"Uploaded file: {original_name}",
        request.remote_addr
    )

    return "File uploaded successfully! <br><br><a href='/assets'>Back to Assets</a>"

@app.route("/assets/download/<int:asset_id>")
@role_required("admin")
def download_asset(asset_id):

    conn = get_db()

    # Get the asset
    asset = conn.execute(
        """
        SELECT * FROM assets
        WHERE id = ?
        """,
        (asset_id,)
    ).fetchone()

    if not asset:
        conn.close()
        return "File not found!", 404

    # Check if current user is the owner
    if asset["owner_id"] == session["user_id"]:
        allowed = True

    else:
        # Check shared permission
        permission = conn.execute(
            """
            SELECT permission
            FROM asset_permissions
            WHERE asset_id = ? AND user_id = ?
            """,
            (asset_id, session["user_id"])
        ).fetchone()

        allowed = permission and permission["permission"] == "download"

    conn.close()

    if not allowed:
        return "Access Denied: You do not have download permission.", 403

    log_action(
        session["user_id"],
        "FILE_DOWNLOAD",
        f"Downloaded file: {asset['filename']}",
        request.remote_addr
    )

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        asset["stored_name"],
        as_attachment=True,
        download_name=asset["filename"]
    )

@app.route("/assets/share/<int:asset_id>", methods=["POST"])
@role_required("admin")
def share_asset(asset_id):

    user_email = request.form["email"]
    permission = request.form["permission"]

    if permission not in ["view", "download"]:
        return "Invalid permission!", 400

    conn = get_db()

    # Check that the logged-in user owns this asset
    asset = conn.execute(
        """
        SELECT * FROM assets
        WHERE id = ? AND owner_id = ?
        """,
        (asset_id, session["user_id"])
    ).fetchone()

    if not asset:
        conn.close()
        return "Access Denied: You are not the owner.", 403

    # Find the user receiving permission
    user = conn.execute(
        """
        SELECT id FROM users
        WHERE email = ?
        """,
        (user_email,)
    ).fetchone()

    if not user:
        conn.close()
        return "User not found!", 404

    # Add or update permission
    existing = conn.execute(
        """
        SELECT id FROM asset_permissions
        WHERE asset_id = ? AND user_id = ?
        """,
        (asset_id, user["id"])
    ).fetchone()

    if existing:
        conn.execute(
            """
            UPDATE asset_permissions
            SET permission = ?
            WHERE id = ?
            """,
            (permission, existing["id"])
        )
    else:
        conn.execute(
            """
            INSERT INTO asset_permissions
            (asset_id, user_id, permission)
            VALUES (?, ?, ?)
            """,
            (asset_id, user["id"], permission)
        )

    conn.commit()
    conn.close()

    log_action(
        session["user_id"],
        "PERMISSION_CHANGE",
        f"Shared file ID {asset_id} with {user_email} - {permission} permission",
        request.remote_addr
    )


    return "Permission granted successfully! <br><br><a href='/assets'>Back to Assets</a>"

if __name__ == "__main__":
    app.run(debug=True)

