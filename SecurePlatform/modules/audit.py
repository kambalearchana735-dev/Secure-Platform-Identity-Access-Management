from database.database import get_db


def log_action(user_id, action, details="", ip_address=""):
    conn = get_db()

    conn.execute(
        """
        INSERT INTO audit_logs
        (user_id, action, details, ip_address)
        VALUES (?, ?, ?, ?)
        """,
        (
            user_id,
            action,
            details,
            ip_address
        )
    )

    conn.commit()
    conn.close()
