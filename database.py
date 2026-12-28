import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
import hashlib
import secrets
import hmac

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "soc.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()
    try:
        connection.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass

    connection.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT,
            event_type TEXT,
            username TEXT,
            description TEXT,
            anomaly_score REAL DEFAULT 0,
            risk_score REAL DEFAULT 0,
            severity TEXT DEFAULT 'LOW',
            status TEXT DEFAULT 'NEW',
            failed_attempts INTEGER DEFAULT 0,
            request_count INTEGER DEFAULT 0,
            port INTEGER DEFAULT 443,
            login_hour INTEGER DEFAULT 12,
            incident_id TEXT,
            priority TEXT DEFAULT 'LOW',
            assigned_analyst TEXT,
            status_updated_at TEXT
        )
    """)

    # Migrate existing tables that may be missing the new columns.
    # Each ALTER TABLE is wrapped in a try/except so it is safe to run
    # repeatedly — SQLite raises an error if the column already exists.
    new_columns = [
        ("failed_attempts", "INTEGER DEFAULT 0"),
        ("request_count", "INTEGER DEFAULT 0"),
        ("port", "INTEGER DEFAULT 443"),
        ("login_hour", "INTEGER DEFAULT 12"),
        ("incident_id", "TEXT"),
        ("priority", "TEXT DEFAULT 'LOW'"),
        ("assigned_analyst", "TEXT"),
        ("status_updated_at", "TEXT"),
    ]

    for column_name, column_type in new_columns:
        try:
            connection.execute(
                f"ALTER TABLE security_events ADD COLUMN {column_name} {column_type}"
            )
        except sqlite3.OperationalError:
            # Column already exists — safe to ignore.
            pass

    # Users Table
    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT DEFAULT 'Security Analyst',
            created_at TEXT NOT NULL,
            full_name TEXT,
            status TEXT NOT NULL DEFAULT 'APPROVED',
            reviewed_by TEXT,
            reviewed_at TEXT,
            updated_at TEXT,
            last_login_at TEXT
        )
    """)

    # Non-destructive migrations for existing users tables
    user_new_columns = [
        ("full_name", "TEXT"),
        ("status", "TEXT NOT NULL DEFAULT 'APPROVED'"),
        ("reviewed_by", "TEXT"),
        ("reviewed_at", "TEXT"),
        ("updated_at", "TEXT"),
        ("last_login_at", "TEXT"),
    ]
    for column_name, column_type in user_new_columns:
        try:
            connection.execute(
                f"ALTER TABLE users ADD COLUMN {column_name} {column_type}"
            )
        except sqlite3.OperationalError:
            pass

    # Backfill full_name and status defaults for pre-existing accounts without deleting or altering roles/passwords
    connection.execute("""
        UPDATE users
        SET status = 'APPROVED'
        WHERE status IS NULL OR TRIM(status) = ''
    """)
    connection.execute("""
        UPDATE users
        SET full_name = 'System Administrator'
        WHERE LOWER(username) = 'admin' AND (full_name IS NULL OR TRIM(full_name) = '')
    """)

    # Enforce case-insensitive uniqueness on username and email
    try:
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users(LOWER(username))"
        )
    except sqlite3.OperationalError:
        pass
    try:
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users(LOWER(email)) WHERE email IS NOT NULL"
        )
    except sqlite3.OperationalError:
        pass

    # User Sessions Table
    connection.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    # Seed initial administrator 'admin' with 'admin123' only if users table is empty
    cursor = connection.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        salt = secrets.token_hex(16)
        pw_hash = hashlib.pbkdf2_hmac(
            "sha256",
            b"admin123",
            salt.encode("utf-8"),
            100000
        ).hex()
        now_iso = datetime.now().isoformat()
        connection.execute(
            """
            INSERT INTO users (username, full_name, email, password_hash, salt, role, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("admin", "System Administrator", "admin@autonomous-soc.local", pw_hash, salt, "Administrator", "APPROVED", now_iso)
        )

    connection.commit()
    connection.close()


def add_event(event):
    connection = get_connection()

    cursor = connection.execute("""
        INSERT INTO security_events (
            timestamp,
            source_ip,
            event_type,
            username,
            description,
            anomaly_score,
            risk_score,
            severity,
            status,
            failed_attempts,
            request_count,
            port,
            login_hour,
            incident_id,
            priority,
            status_updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event["timestamp"],
        event.get("source_ip"),
        event.get("event_type"),
        event.get("username"),
        event.get("description"),
        event.get("anomaly_score", 0),
        event.get("risk_score", 0),
        event.get("severity", "LOW"),
        event.get("status", "NEW"),
        event.get("failed_attempts", 0),
        event.get("request_count", 0),
        event.get("port", 443),
        event.get("login_hour", 12),
        event.get("incident_id"),
        event.get("priority", "LOW"),
        datetime.now().isoformat(),
    ))

    connection.commit()
    event_id = cursor.lastrowid
    connection.close()

    return event_id


def get_events(limit=100):
    connection = get_connection()

    rows = connection.execute("""
        SELECT *
        FROM security_events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_paginated_events(
    page: int = 1,
    limit: int = 25,
    offset: int = None,
    severity: str = None,
    search: str = None
):
    """
    Retrieve paginated security events using SQLite LIMIT and OFFSET,
    sorted newest first (id DESC), with optional severity filter and search query.
    Returns: (events: list[dict], total_matching: int)
    """
    connection = get_connection()
    c = connection.cursor()

    if limit is None or limit <= 0:
        limit = 25

    if offset is None:
        if page is None or page < 1:
            page = 1
        offset = (page - 1) * limit

    where_clauses = []
    params = []

    # Severity filter
    if severity and severity.upper() != "ALL":
        where_clauses.append("UPPER(severity) = ?")
        params.append(severity.upper().strip())

    # Multi-field search
    order_sql = "ORDER BY id DESC"
    order_params = []

    if search and search.strip():
        raw_search = search.strip()
        term = f"%{raw_search}%"
        has_hash_prefix = raw_search.startswith("#")
        clean_id = raw_search.lstrip("#").strip()

        if has_hash_prefix and clean_id.isdigit():
            # Exact Event ID search when prefixed with '#' (e.g. #100, #335)
            where_clauses.append("id = ?")
            params.append(int(clean_id))
        else:
            id_clause = ""
            id_params = []
            exact_id_param = -1
            if clean_id.isdigit():
                id_clause = "OR id = ? "
                exact_id_param = int(clean_id)
                id_params = [exact_id_param]

            search_sql = f"""(
                CAST(id AS TEXT) LIKE ?
                {id_clause}
                OR LOWER(COALESCE(incident_id, '')) LIKE LOWER(?)
                OR (incident_id IS NULL AND risk_score >= 60 AND LOWER('INC-' || id) LIKE LOWER(?))
                OR LOWER(COALESCE(source_ip, '')) LIKE LOWER(?)
                OR CAST(port AS TEXT) LIKE ?
                OR LOWER(COALESCE(event_type, '')) LIKE LOWER(?)
                OR REPLACE(LOWER(COALESCE(event_type, '')), '_', ' ') LIKE LOWER(?)
                OR LOWER(COALESCE(username, '')) LIKE LOWER(?)
                OR LOWER(COALESCE(description, '')) LIKE LOWER(?)
                OR LOWER(COALESCE(severity, '')) LIKE LOWER(?)
                OR LOWER(COALESCE(status, '')) LIKE LOWER(?)
                OR LOWER(COALESCE(priority, '')) LIKE LOWER(?)
                OR LOWER(COALESCE(assigned_analyst, '')) LIKE LOWER(?)
            )"""
            where_clauses.append(search_sql)
            params.append(term)
            params.extend(id_params)
            params.extend([term] * 12)

            # Rank exact Event ID, Incident ID, and Port matches ahead of partial matches
            order_sql = """
                ORDER BY
                    CASE
                        WHEN id = ? THEN 0
                        WHEN UPPER(COALESCE(incident_id, '')) = UPPER(?) THEN 1
                        WHEN incident_id IS NULL AND risk_score >= 60 AND UPPER('INC-' || id) = UPPER(?) THEN 1
                        WHEN CAST(port AS TEXT) = ? THEN 2
                        ELSE 3
                    END,
                    id DESC
            """
            order_params = [exact_id_param, raw_search, raw_search, raw_search]

    where_sql = ""
    if where_clauses:
        where_sql = "WHERE " + " AND ".join(where_clauses)

    # 1. Total matching count
    c.execute(f"SELECT COUNT(*) FROM security_events {where_sql}", params)
    total_count = c.fetchone()[0]

    # 2. Paginated rows (exact matches first when searching, then newest first)
    query_sql = f"""
        SELECT *
        FROM security_events
        {where_sql}
        {order_sql}
        LIMIT ? OFFSET ?
    """
    c.execute(query_sql, params + order_params + [limit, offset])
    rows = c.fetchall()
    connection.close()

    return [dict(row) for row in rows], total_count


def get_event_by_id(event_id):
    """Return a single event by its ID, or None if not found."""
    connection = get_connection()

    row = connection.execute("""
        SELECT *
        FROM security_events
        WHERE id = ?
    """, (event_id,)).fetchone()

    connection.close()

    if row is None:
        return None

    return dict(row)


def update_event_status(event_id, status):
    connection = get_connection()

    connection.execute(
        """
        UPDATE security_events
        SET status = ?,
            status_updated_at = ?
        WHERE id = ?
        """,
        (status, datetime.now().isoformat(), event_id)
    )

    connection.commit()
    connection.close()


def update_event_analyst(event_id, analyst):
    """Persist the assigned analyst for an event."""
    connection = get_connection()

    connection.execute(
        """
        UPDATE security_events
        SET assigned_analyst = ?
        WHERE id = ?
        """,
        (analyst, event_id)
    )

    connection.commit()
    connection.close()


# =====================================================================
# AUTHENTICATION, REGISTRATION & ACCOUNT MANAGEMENT
# =====================================================================

ROLE_ADMIN = "Administrator"
ROLE_ANALYST = "Security Analyst"
ALLOWED_ROLES = (ROLE_ADMIN, ROLE_ANALYST)
# Preserve privilege compatibility with the pre-existing seeded 'Senior SOC Analyst' admin account
ADMIN_ROLE_KEYS = {"administrator", "senior soc analyst", "admin"}

STATUS_PENDING = "PENDING"
STATUS_APPROVED = "APPROVED"
STATUS_REJECTED = "REJECTED"
STATUS_DISABLED = "DISABLED"
ALLOWED_STATUSES = (STATUS_PENDING, STATUS_APPROVED, STATUS_REJECTED, STATUS_DISABLED)


def is_admin_role(role: str) -> bool:
    """Return True if the role carries administrator privileges."""
    if not role:
        return False
    return role.strip().lower() in ADMIN_ROLE_KEYS


def serialize_public_user(user_row) -> dict:
    """Serialize a user row without ever exposing password_hash or salt."""
    if not user_row:
        return None
    u = dict(user_row)
    role_val = u.get("role") or ROLE_ANALYST
    status_val = (u.get("status") or STATUS_APPROVED).upper()
    return {
        "id": u.get("id"),
        "full_name": u.get("full_name") or u.get("username"),
        "username": u.get("username"),
        "email": u.get("email"),
        "role": role_val,
        "is_admin": is_admin_role(role_val),
        "status": status_val,
        "created_at": u.get("created_at"),
        "reviewed_by": u.get("reviewed_by"),
        "reviewed_at": u.get("reviewed_at"),
        "updated_at": u.get("updated_at"),
        "last_login_at": u.get("last_login_at"),
    }


def hash_password(password: str, salt: str = None) -> tuple[str, str]:
    """Hash password using PBKDF2-HMAC-SHA256 with 100,000 iterations."""
    if not salt:
        salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100000
    ).hex()
    return hashed, salt


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    """Safely compare password hash against stored hash."""
    hashed, _ = hash_password(password, salt)
    return hmac.compare_digest(hashed, password_hash)


def get_user_by_username_or_email(identifier: str):
    """Retrieve user record by username or email (case-insensitive)."""
    connection = get_connection()
    row = connection.execute(
        """
        SELECT * FROM users
        WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)
        LIMIT 1
        """,
        (identifier, identifier)
    ).fetchone()
    connection.close()
    if row:
        return dict(row)
    return None


def get_user_by_id(user_id: int):
    """Retrieve public user record by user ID without password hash or salt."""
    connection = get_connection()
    row = connection.execute(
        """
        SELECT id, username, full_name, email, role, status, created_at,
               reviewed_by, reviewed_at, updated_at, last_login_at
        FROM users
        WHERE id = ?
        LIMIT 1
        """,
        (user_id,)
    ).fetchone()
    connection.close()
    if row:
        return serialize_public_user(row)
    return None


def register_pending_user(full_name: str, username: str, email: str, password: str) -> tuple[dict, str]:
    """
    Create a new self-registered account strictly as PENDING + Security Analyst.
    Returns (public_user_dict, None) on success or (None, error_message) on conflict.
    """
    clean_name = full_name.strip()
    clean_username = username.strip()
    clean_email = email.strip().lower()

    connection = get_connection()
    try:
        dup_user = connection.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1",
            (clean_username,)
        ).fetchone()
        if dup_user:
            return None, "An account with this username already exists."

        dup_email = connection.execute(
            "SELECT id FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1",
            (clean_email,)
        ).fetchone()
        if dup_email:
            return None, "An account with this email address already exists."

        pw_hash, salt = hash_password(password)
        now_iso = datetime.now().isoformat()

        # Hardcode Security Analyst + PENDING so registration can never bypass approval or escalate privileges
        cursor = connection.execute(
            """
            INSERT INTO users (
                full_name, username, email, password_hash, salt, role, status, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                clean_name,
                clean_username,
                clean_email,
                pw_hash,
                salt,
                ROLE_ANALYST,
                STATUS_PENDING,
                now_iso,
                now_iso,
            )
        )
        new_id = cursor.lastrowid
        connection.commit()

        row = connection.execute(
            """
            SELECT id, username, full_name, email, role, status, created_at,
                   reviewed_by, reviewed_at, updated_at, last_login_at
            FROM users WHERE id = ?
            """,
            (new_id,)
        ).fetchone()
        return serialize_public_user(row), None
    except sqlite3.IntegrityError:
        return None, "An account with this username or email address already exists."
    finally:
        connection.close()


def update_user_last_login(user_id: int):
    """Record the timestamp of the user's most recent successful login."""
    connection = get_connection()
    connection.execute(
        "UPDATE users SET last_login_at = ? WHERE id = ?",
        (datetime.now().isoformat(), user_id)
    )
    connection.commit()
    connection.close()


def create_user_session(user_id: int, username: str, role: str, hours: int = 24) -> str:
    """Generate and store an authentication session token."""
    token = secrets.token_hex(32)
    created_at = datetime.now()
    expires_at = created_at + timedelta(hours=hours)

    connection = get_connection()
    connection.execute(
        """
        INSERT INTO user_sessions (token, user_id, username, role, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (token, user_id, username, role, created_at.isoformat(), expires_at.isoformat())
    )
    connection.commit()
    connection.close()
    return token


def get_valid_session(token: str):
    """
    Validate a session token against both user_sessions and live users state.
    If the session is expired, user was deleted, or user status is not APPROVED,
    the session is revoked and None is returned.
    """
    if not token:
        return None

    connection = get_connection()
    row = connection.execute(
        """
        SELECT s.token, s.user_id, s.username, s.created_at, s.expires_at,
               u.full_name, u.email, u.role AS live_role, u.status AS live_status,
               u.created_at AS user_created_at, u.last_login_at
        FROM user_sessions s
        LEFT JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        LIMIT 1
        """,
        (token,)
    ).fetchone()
    connection.close()

    if not row:
        return None

    data = dict(row)

    # Check token expiry
    try:
        expires_at = datetime.fromisoformat(data["expires_at"])
        if datetime.now() > expires_at:
            revoke_session(token)
            return None
    except Exception:
        revoke_session(token)
        return None

    # Check live account existence and APPROVED status
    live_status = (data.get("live_status") or "").upper()
    if data.get("live_role") is None or live_status != STATUS_APPROVED:
        revoke_session(token)
        return None

    live_role = data["live_role"]
    return {
        "token": data["token"],
        "user_id": data["user_id"],
        "username": data["username"],
        "full_name": data.get("full_name") or data["username"],
        "email": data.get("email"),
        "role": live_role,
        "is_admin": is_admin_role(live_role),
        "status": live_status,
        "created_at": data.get("created_at"),
        "expires_at": data["expires_at"],
        "user_created_at": data.get("user_created_at"),
        "last_login_at": data.get("last_login_at"),
    }


def revoke_session(token: str):
    """Delete a session token on logout or expiry."""
    connection = get_connection()
    connection.execute("DELETE FROM user_sessions WHERE token = ?", (token,))
    connection.commit()
    connection.close()


def revoke_all_user_sessions(user_id: int):
    """Revoke every active session token belonging to a user."""
    connection = get_connection()
    connection.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))
    connection.commit()
    connection.close()


def list_all_users(status_filter: str = None) -> tuple[list[dict], dict]:
    """Return public user records (optionally filtered by status) and summary counts."""
    connection = get_connection()
    all_rows = connection.execute(
        """
        SELECT id, username, full_name, email, role, status, created_at,
               reviewed_by, reviewed_at, updated_at, last_login_at
        FROM users
        ORDER BY
            CASE UPPER(COALESCE(status, 'APPROVED'))
                WHEN 'PENDING' THEN 0
                WHEN 'APPROVED' THEN 1
                WHEN 'DISABLED' THEN 2
                WHEN 'REJECTED' THEN 3
                ELSE 4
            END,
            id DESC
        """
    ).fetchall()
    connection.close()

    all_users = [serialize_public_user(r) for r in all_rows]
    counts = {
        "total": len(all_users),
        "pending": sum(1 for u in all_users if u["status"] == STATUS_PENDING),
        "approved": sum(1 for u in all_users if u["status"] == STATUS_APPROVED),
        "rejected": sum(1 for u in all_users if u["status"] == STATUS_REJECTED),
        "disabled": sum(1 for u in all_users if u["status"] == STATUS_DISABLED),
        "admins": sum(1 for u in all_users if u["status"] == STATUS_APPROVED and u["is_admin"]),
    }

    if status_filter and status_filter.strip().upper() != "ALL":
        target = status_filter.strip().upper()
        filtered = [u for u in all_users if u["status"] == target]
        return filtered, counts

    return all_users, counts


def count_approved_admins() -> int:
    """Return how many approved administrator accounts currently exist."""
    connection = get_connection()
    rows = connection.execute(
        "SELECT role FROM users WHERE UPPER(COALESCE(status, 'APPROVED')) = 'APPROVED'"
    ).fetchall()
    connection.close()
    return sum(1 for r in rows if is_admin_role(r[0]))


def update_user_approval(
    user_id: int,
    new_status: str,
    reviewer_username: str,
    new_role: str = None
) -> dict:
    """Update account approval status (and optional role). Revokes sessions on REJECTED/DISABLED."""
    now_iso = datetime.now().isoformat()
    status_upper = new_status.strip().upper()

    connection = get_connection()
    if new_role:
        connection.execute(
            """
            UPDATE users
            SET status = ?, role = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (status_upper, new_role, reviewer_username, now_iso, now_iso, user_id)
        )
        connection.execute(
            "UPDATE user_sessions SET role = ? WHERE user_id = ?",
            (new_role, user_id)
        )
    else:
        connection.execute(
            """
            UPDATE users
            SET status = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (status_upper, reviewer_username, now_iso, now_iso, user_id)
        )

    if status_upper in (STATUS_REJECTED, STATUS_DISABLED):
        connection.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))

    connection.commit()
    row = connection.execute(
        """
        SELECT id, username, full_name, email, role, status, created_at,
               reviewed_by, reviewed_at, updated_at, last_login_at
        FROM users WHERE id = ?
        """,
        (user_id,)
    ).fetchone()
    connection.close()
    return serialize_public_user(row)


def delete_rejected_user(user_id: int) -> bool:
    """Permanently delete a REJECTED user registration and any leftover session rows."""
    connection = get_connection()
    connection.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))
    cursor = connection.execute(
        "DELETE FROM users WHERE id = ? AND UPPER(COALESCE(status, '')) = ?",
        (user_id, STATUS_REJECTED)
    )
    connection.commit()
    deleted = cursor.rowcount > 0
    connection.close()
    return deleted


def update_user_role(user_id: int, new_role: str) -> dict:
    """Update a user's assigned role and sync active session records."""
    now_iso = datetime.now().isoformat()
    connection = get_connection()
    connection.execute(
        "UPDATE users SET role = ?, updated_at = ? WHERE id = ?",
        (new_role, now_iso, user_id)
    )
    connection.execute(
        "UPDATE user_sessions SET role = ? WHERE user_id = ?",
        (new_role, user_id)
    )
    connection.commit()
    row = connection.execute(
        """
        SELECT id, username, full_name, email, role, status, created_at,
               reviewed_by, reviewed_at, updated_at, last_login_at
        FROM users WHERE id = ?
        """,
        (user_id,)
    ).fetchone()
    connection.close()
    return serialize_public_user(row)


def delete_rejected_user(user_id: int) -> bool:
    """Permanently delete a REJECTED user registration and any leftover session rows."""
    connection = get_connection()
    connection.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))
    cursor = connection.execute(
        "DELETE FROM users WHERE id = ? AND UPPER(COALESCE(status, '')) = ?",
        (user_id, STATUS_REJECTED)
    )
    connection.commit()
    deleted = cursor.rowcount > 0
    connection.close()
    return deleted
