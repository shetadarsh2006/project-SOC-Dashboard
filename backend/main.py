# pyrefly: ignore[missing-import]
from fastapi import FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from datetime import datetime
import random
import csv
import io
import math
import re

from database import (
    initialize_database,
    get_connection,
    add_event,
    get_events,
    get_paginated_events,
    get_event_by_id,
    update_event_status,
    update_event_analyst,
    get_user_by_username_or_email,
    get_user_by_id,
    verify_password,
    register_pending_user,
    update_user_last_login,
    create_user_session,
    get_valid_session,
    revoke_session,
    list_all_users,
    update_user_approval,
    update_user_role,
    delete_rejected_user,
    count_approved_admins,
    is_admin_role,
    ALLOWED_ROLES,
    ALLOWED_STATUSES,
    ROLE_ADMIN,
    ROLE_ANALYST,
    STATUS_PENDING,
    STATUS_APPROVED,
    STATUS_REJECTED,
    STATUS_DISABLED,
)
from detector import AnomalyDetector
from riskengine import calculate_risk


app = FastAPI(
    title="Autonomous SOC Dashboard",
    description="AI-powered Security Operations Center",
    version="1.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


detector = AnomalyDetector()


class SecurityEvent(BaseModel):
    source_ip: str
    event_type: str
    username: str = "unknown"
    description: str = ""
    failed_attempts: int = 0
    request_count: int = 0
    port: int = 443
    login_hour: int = 12


@app.on_event("startup")
def startup():

    initialize_database()

    existing_events = get_events(100)

    if len(existing_events) >= 5:
        detector.train(existing_events)


@app.get("/")
def root():

    return {
        "message": "Autonomous SOC Dashboard API",
        "status": "online"
    }


@app.get("/api/events")
def events(
    page: int = 1,
    limit: int = 25,
    offset: int = None,
    severity: str = None,
    search: str = None,
    format: str = None
):
    """
    Retrieve paginated security events using SQLite LIMIT and OFFSET,
    sorted by newest first (id DESC), with search and severity filters.
    """
    evs, total = get_paginated_events(
        page=page,
        limit=limit,
        offset=offset,
        severity=severity,
        search=search
    )

    if format == "list":
        return evs

    calc_limit = limit if (limit and limit > 0) else 25
    total_pages = math.ceil(total / calc_limit) if total > 0 else 1
    current_page = page if (offset is None) else (offset // calc_limit + 1)
    effective_offset = (current_page - 1) * calc_limit if offset is None else offset

    return {
        "events": evs,
        "total": total,
        "page": current_page,
        "limit": calc_limit,
        "total_pages": total_pages,
        "offset": effective_offset
    }


@app.get("/api/events/{event_id}")
def get_single_event(event_id: int):
    """Return a single event by ID."""

    event = get_event_by_id(event_id)

    if event is None:
        return {"error": "Event not found"}

    return event


@app.post("/api/events")
def create_event(event: SecurityEvent):

    event_data = event.model_dump()

    anomaly_score = detector.predict(event_data)

    risk_score, severity = calculate_risk(
        event_data,
        anomaly_score
    )

    event_data["timestamp"] = datetime.now().isoformat()
    event_data["anomaly_score"] = anomaly_score
    event_data["risk_score"] = risk_score
    event_data["severity"] = severity
    event_data["status"] = "NEW"

    if event_data["risk_score"] >= 80:
        event_data["priority"] = "CRITICAL"
    elif event_data["risk_score"] >= 60:
        event_data["priority"] = "HIGH"
    elif event_data["risk_score"] >= 30:
        event_data["priority"] = "MEDIUM"
    else:
        event_data["priority"] = "LOW"

    incident_created = risk_score >= 60

    event_id = add_event(event_data)

    # Build incident_id after we know the event_id.
    incident_id = f"INC-{event_id}" if incident_created else None

    # Persist the incident_id back into the database row.
    if incident_id:
        from database import get_connection
        conn = get_connection()
        conn.execute(
            "UPDATE security_events SET incident_id = ? WHERE id = ?",
            (incident_id, event_id)
        )
        conn.commit()
        conn.close()

    if incident_created:
        if event_data["event_type"] == "brute_force":
            automated_response = "BLOCK_SOURCE_IP"  
        elif event_data["event_type"] == "malware":
            automated_response = "ISOLATE_HOST"
        elif event_data["event_type"] == "port_scan":
            automated_response = "INVESTIGATE_SOURCE_IP"
        elif event_data["event_type"] == "failed_login":
            automated_response = "MONITOR_ACCOUNT"
        else:
            automated_response = "INVESTIGATE_EVENT"
    else:
        automated_response = "NO_ACTION"

    
    if automated_response == "BLOCK_SOURCE_IP":
        response_status = "SIMULATED_IP_BLOCK"
    elif automated_response == "MONITOR_ACCOUNT":
        response_status = "SIMULATED_ACCOUNT_PROTECTION"
    else:
        response_status = "NO_RESPONSE"

    return {
        "id": event_id,
        "message": "Security event analyzed",
        "anomaly_score": anomaly_score,
        "risk_score": risk_score,
        "severity": severity,
        "incident_created": incident_created,
        "incident_id": incident_id,
        "automated_response": automated_response,
        "response_status": response_status
    }


@app.post("/api/demo-events")
def generate_demo_events():

    event_types = [
        "login",
        "failed_login",
        "brute_force",
        "port_scan",
        "malware",
        "web_request"
    ]

    event_type = random.choice(event_types)

    if event_type == "brute_force":
        failed_attempts = random.randint(8, 20)
        request_count = random.randint(50, 150)

    elif event_type == "malware":
        failed_attempts = random.randint(0, 5)
        request_count = random.randint(100, 250)

    elif event_type == "port_scan":
        failed_attempts = random.randint(0, 3)
        request_count = random.randint(100, 300)

    else:
        failed_attempts = random.randint(0, 3)
        request_count = random.randint(1, 80)

    demo_event = SecurityEvent(
        source_ip=f"192.168.1.{random.randint(2, 254)}",
        event_type=event_type,
        username=random.choice([
            "admin",
            "user",
            "guest",
            "system"
        ]),
        description=f"Detected {event_type} activity",
        failed_attempts=failed_attempts,
        request_count=request_count,
        port=random.choice([22, 80, 443, 3389]),
        login_hour=datetime.now().hour
    )

    return create_event(demo_event)


@app.get("/api/system/health")
def system_health():
    """Genuinely verify running backend services and database health."""
    db_connected = False
    row_count = 0
    journal_mode = "WAL"
    try:
        conn = get_connection()
        c = conn.cursor()
        c.execute("PRAGMA journal_mode")
        row = c.fetchone()
        if row:
            journal_mode = row[0].upper()
        c.execute("SELECT COUNT(*) FROM security_events")
        row_count = c.fetchone()[0]
        conn.close()
        db_connected = True
    except Exception:
        db_connected = False

    ai_trained = bool(getattr(detector, "trained", False))
    ai_estimators = getattr(getattr(detector, "model", None), "n_estimators", 100)

    return {
        "status": "healthy" if db_connected else "degraded",
        "timestamp": datetime.now().isoformat(),
        "services": {
            "gateway": {
                "name": "FastAPI Core Gateway",
                "detail": "ASGI Service (Uvicorn)",
                "status": "ONLINE (PORT 8000)",
                "online": True,
                "port": 8000
            },
            "database": {
                "name": "SQLite Data Store",
                "detail": f"data/soc.db ({journal_mode} Mode)",
                "records": row_count,
                "status": "CONNECTED" if db_connected else "DISCONNECTED",
                "online": db_connected
            },
            "anomaly_engine": {
                "name": "Anomaly Engine",
                "detail": f"Isolation Forest ({ai_estimators} estimators)",
                "status": "TRAINED" if ai_trained else "INITIALIZING",
                "online": ai_trained
            },
            "rulebase": {
                "name": "Risk Evaluation Rulebase",
                "detail": "Multi-factor Scoring Engine",
                "status": "ACTIVE",
                "online": True
            },
            "telemetry": {
                "name": "Telemetry Last Polled",
                "detail": "5-second interval heartbeat",
                "last_poll": datetime.now().isoformat()
            }
        }
    }


@app.get("/api/stats")
def statistics():

    events = get_events(1000)

    total = len(events)

    critical = len([
        e for e in events
        if e["severity"] == "CRITICAL"
    ])

    high = len([
        e for e in events
        if e["severity"] == "HIGH"
    ])

    medium = len([
        e for e in events
        if e["severity"] == "MEDIUM"
    ])

    anomalies = len([
        e for e in events
        if (e.get("anomaly_score") or 0) > 50
    ])

    if total:
        average_risk = round(
            sum(e["risk_score"] for e in events) / total,
            2
        )
    else:
        average_risk = 0

    # Incident status counters (from the database).
    open_count = len([
        e for e in events
        if e.get("status") in ("NEW", "OPEN")
        and e["severity"] in ("CRITICAL", "HIGH", "MEDIUM")
    ])

    investigating_count = len([
        e for e in events
        if e.get("status") == "INVESTIGATING"
    ])

    resolved_count = len([
        e for e in events
        if e.get("status") == "RESOLVED"
    ])

    return {
        "total_events": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "average_risk": average_risk,
        "anomalies": anomalies,
        "open": open_count,
        "investigating": investigating_count,
        "resolved": resolved_count,
    }
    
    
class StatusUpdate(BaseModel):
    status: str


@app.put("/api/events/{event_id}/status")
def update_status(event_id: int, data: StatusUpdate):

    allowed_statuses = ["OPEN", "INVESTIGATING", "RESOLVED"]

    if data.status not in allowed_statuses:
        return {"error": "Invalid status"}

    update_event_status(event_id, data.status)

    return {
        "message": "Status updated",
        "event_id": event_id,
        "status": data.status
    }


class AnalystUpdate(BaseModel):
    analyst: str


@app.put("/api/events/{event_id}/analyst")
def update_analyst(event_id: int, data: AnalystUpdate):
    """Persist the assigned analyst for an event."""

    update_event_analyst(event_id, data.analyst)

    return {
        "message": "Analyst assigned",
        "event_id": event_id,
        "analyst": data.analyst
    }


@app.get("/api/export/events")
def export_events_csv():
    """Priority 8: CSV export of all security events."""

    events = get_events(10000)

    output = io.StringIO()
    writer = csv.writer(output)

    # Header row
    if events:
        writer.writerow(events[0].keys())
    else:
        writer.writerow([
            "id", "timestamp", "source_ip", "event_type",
            "username", "description", "anomaly_score",
            "risk_score", "severity", "status",
            "failed_attempts", "request_count", "port",
            "login_hour", "incident_id", "priority",
            "assigned_analyst", "status_updated_at"
        ])

    for event in events:
        writer.writerow(event.values())

    output.seek(0)

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=security_events.csv"
        }
    )


# =====================================================================
# AUTHENTICATION, REGISTRATION & ADMIN ACCOUNT MANAGEMENT ENDPOINTS
# =====================================================================

USERNAME_REGEX = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class LoginRequest(BaseModel):
    username: str
    password: str
    remember_me: bool = False


class RegisterRequest(BaseModel):
    full_name: str
    username: str
    email: str
    password: str
    confirm_password: str


class ApproveUserRequest(BaseModel):
    role: str = ROLE_ANALYST


class UpdateRoleRequest(BaseModel):
    role: str


class UpdateUserStatusRequest(BaseModel):
    status: str


def _validate_registration_password(password: str):
    """Enforce strong password rules for new analyst registrations."""
    if len(password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long."
        )
    if len(password) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must not exceed 128 characters."
        )
    if not re.search(r"[A-Z]", password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must include at least one uppercase letter."
        )
    if not re.search(r"[a-z]", password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must include at least one lowercase letter."
        )
    if not re.search(r"\d", password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must include at least one number."
        )
    if not re.search(r"[^A-Za-z0-9]", password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must include at least one special character."
        )


def _extract_token(authorization: str = None, x_session_token: str = None) -> str:
    """Extract session token from Bearer header or custom header."""
    if authorization and authorization.startswith("Bearer "):
        return authorization.split(" ", 1)[1].strip()
    if authorization:
        return authorization.strip()
    if x_session_token:
        return x_session_token.strip()
    return None


def _require_authenticated_session(authorization: str = None, x_session_token: str = None) -> dict:
    """Verify session token against active sessions and live APPROVED user status."""
    token = _extract_token(authorization, x_session_token)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No session token provided"
        )

    session = get_valid_session(token)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired, been revoked, or the account is not approved."
        )
    return session


def _require_admin_session(authorization: str = None, x_session_token: str = None) -> dict:
    """Verify session token and ensure the authenticated user has Administrator privileges."""
    session = _require_authenticated_session(authorization, x_session_token)
    if not session.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges are required to perform this action."
        )
    return session


@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register(request: RegisterRequest):
    """
    Submit a new account registration request.
    All registrations are strictly created with PENDING status and Security Analyst role.
    Administrator approval is mandatory before login is allowed.
    """
    full_name = (request.full_name or "").strip()
    username = (request.username or "").strip()
    email = (request.email or "").strip().lower()
    password = request.password or ""
    confirm_password = request.confirm_password or ""

    if len(full_name) < 2 or len(full_name) > 80:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Full name must be between 2 and 80 characters."
        )

    if not USERNAME_REGEX.match(username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username must be 3-32 characters and contain only letters, numbers, dots, underscores, or hyphens."
        )

    if len(email) > 120 or not EMAIL_REGEX.match(email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a valid email address."
        )

    _validate_registration_password(password)

    if password != confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password and confirm password do not match."
        )

    user, error_msg = register_pending_user(full_name, username, email, password)
    if error_msg:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=error_msg
        )

    return {
        "registered": True,
        "status": STATUS_PENDING,
        "message": "Registration request submitted. Your account is pending administrator approval before you can sign in.",
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "status": user["status"],
            "created_at": user["created_at"],
        }
    }


@app.post("/api/auth/login")
def login(request: LoginRequest):
    """Authenticate user with salted PBKDF2 hash, enforce APPROVED status, and issue session token."""
    username_or_email = (request.username or "").strip()
    if not username_or_email or not request.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username and password are required"
        )

    user = get_user_by_username_or_email(username_or_email)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )

    valid = verify_password(request.password, user["password_hash"], user["salt"])
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )

    account_status = (user.get("status") or STATUS_APPROVED).upper()
    if account_status == STATUS_PENDING:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account is pending administrator approval. Please wait for an administrator to review your request."
        )
    if account_status == STATUS_REJECTED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account registration request was rejected. Contact a SOC Administrator for assistance."
        )
    if account_status == STATUS_DISABLED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account has been disabled. Contact a SOC Administrator for assistance."
        )
    if account_status != STATUS_APPROVED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is not authorized to sign in."
        )

    hours = 168 if request.remember_me else 24  # 7 days if remember me, else 24 hrs
    token = create_user_session(user["id"], user["username"], user["role"], hours=hours)
    update_user_last_login(user["id"])

    return {
        "authenticated": True,
        "token": token,
        "user": {
            "id": user["id"],
            "full_name": user.get("full_name") or user["username"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "is_admin": is_admin_role(user["role"]),
            "status": account_status,
            "created_at": user.get("created_at")
        }
    }


@app.get("/api/auth/verify")
def verify_session(
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Verify session token and live account approval status for protected pages."""
    session = _require_authenticated_session(authorization, x_session_token)

    return {
        "authenticated": True,
        "user": {
            "id": session.get("user_id"),
            "full_name": session.get("full_name") or session["username"],
            "username": session["username"],
            "email": session.get("email") or f"{session['username']}@autonomous-soc.local",
            "role": session["role"],
            "is_admin": session["is_admin"],
            "status": session["status"],
            "created_at": session.get("user_created_at"),
            "expires_at": session["expires_at"],
            "session_created_at": session.get("created_at")
        }
    }


@app.get("/api/auth/me")
def get_current_user_profile(
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Retrieve detailed user profile and live activity stats for the authenticated analyst."""
    token = _extract_token(authorization, x_session_token)
    session = _require_authenticated_session(authorization, x_session_token)

    # Query real analyst metrics from SQLite
    connection = get_connection()
    c = connection.cursor()
    c.execute(
        "SELECT COUNT(*) FROM security_events WHERE LOWER(assigned_analyst) = LOWER(?)",
        (session["username"],)
    )
    assigned_count = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM security_events WHERE status = 'RESOLVED'")
    resolved_count = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM security_events")
    total_events = c.fetchone()[0]
    connection.close()

    return {
        "authenticated": True,
        "user": {
            "id": session.get("user_id"),
            "full_name": session.get("full_name") or session["username"],
            "username": session["username"],
            "email": session.get("email") or f"{session['username']}@autonomous-soc.local",
            "role": session["role"],
            "is_admin": session["is_admin"],
            "status": session["status"],
            "created_at": session.get("user_created_at"),
            "session": {
                "token_prefix": token[:8] + "..." + token[-6:] if token else "",
                "created_at": session.get("created_at"),
                "expires_at": session["expires_at"]
            },
            "stats": {
                "assigned_events": assigned_count,
                "resolved_events": resolved_count,
                "total_monitored": total_events
            }
        }
    }


@app.post("/api/auth/logout")
def logout(
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Revoke session token on user logout."""
    token = _extract_token(authorization, x_session_token)
    if token:
        revoke_session(token)
    return {"message": "Logged out successfully"}


# =====================================================================
# ADMINISTRATOR ACCOUNT MANAGEMENT ENDPOINTS
# =====================================================================

@app.get("/api/admin/users")
def admin_list_users(
    status_filter: str = None,
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """List user accounts and pending registration requests (Administrator only)."""
    _require_admin_session(authorization, x_session_token)
    users, counts = list_all_users(status_filter=status_filter)
    return {
        "users": users,
        "counts": counts,
        "allowed_roles": list(ALLOWED_ROLES),
    }


@app.post("/api/admin/users/{user_id}/approve")
def admin_approve_user(
    user_id: int,
    data: ApproveUserRequest = None,
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Approve a pending or inactive account registration (Administrator only)."""
    admin_session = _require_admin_session(authorization, x_session_token)

    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    requested_role = (data.role if data and data.role else target["role"]).strip()
    # Allow keeping existing admin role or setting one of the two supported roles
    if requested_role not in ALLOWED_ROLES:
        if requested_role == target["role"] and is_admin_role(requested_role):
            pass
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid role. Allowed roles: {', '.join(ALLOWED_ROLES)}."
            )

    updated = update_user_approval(
        user_id=user_id,
        new_status=STATUS_APPROVED,
        reviewer_username=admin_session["username"],
        new_role=requested_role
    )
    return {
        "message": f"Account '{updated['username']}' approved as {updated['role']}.",
        "user": updated,
    }


@app.post("/api/admin/users/{user_id}/reject")
def admin_reject_user(
    user_id: int,
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Reject a registration request and revoke any active sessions (Administrator only)."""
    admin_session = _require_admin_session(authorization, x_session_token)

    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    if target["id"] == admin_session["user_id"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot reject your own active administrator account."
        )

    if target["status"] == STATUS_APPROVED and target["is_admin"] and count_approved_admins() <= 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot reject the last approved administrator account."
        )

    updated = update_user_approval(
        user_id=user_id,
        new_status=STATUS_REJECTED,
        reviewer_username=admin_session["username"]
    )
    return {
        "message": f"Account '{updated['username']}' has been rejected.",
        "user": updated,
    }


@app.put("/api/admin/users/{user_id}/role")
def admin_change_user_role(
    user_id: int,
    data: UpdateRoleRequest,
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Update a user's role between Administrator and Security Analyst (Administrator only)."""
    admin_session = _require_admin_session(authorization, x_session_token)

    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    new_role = (data.role or "").strip()
    if new_role not in ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role. Allowed roles: {', '.join(ALLOWED_ROLES)}."
        )

    if target["id"] == admin_session["user_id"] and not is_admin_role(new_role):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot remove administrator privileges from your own account."
        )

    if target["status"] == STATUS_APPROVED and target["is_admin"] and not is_admin_role(new_role):
        if count_approved_admins() <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the last approved administrator account."
            )

    updated = update_user_role(user_id=user_id, new_role=new_role)
    return {
        "message": f"Role for '{updated['username']}' updated to {updated['role']}.",
        "user": updated,
    }


@app.put("/api/admin/users/{user_id}/status")
def admin_change_user_status(
    user_id: int,
    data: UpdateUserStatusRequest,
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Enable, disable, approve, or reject a user account (Administrator only)."""
    admin_session = _require_admin_session(authorization, x_session_token)

    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    new_status = (data.status or "").strip().upper()
    if new_status not in (STATUS_APPROVED, STATUS_DISABLED, STATUS_REJECTED):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid status. Allowed values: APPROVED, DISABLED, REJECTED."
        )

    if target["id"] == admin_session["user_id"] and new_status != STATUS_APPROVED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot disable or reject your own active account."
        )

    if target["status"] == STATUS_APPROVED and target["is_admin"] and new_status != STATUS_APPROVED:
        if count_approved_admins() <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot disable the last approved administrator account."
            )

    updated = update_user_approval(
        user_id=user_id,
        new_status=new_status,
        reviewer_username=admin_session["username"]
    )
    return {
        "message": f"Status for '{updated['username']}' updated to {updated['status']}.",
        "user": updated,
    }


@app.delete("/api/admin/users/{user_id}")
def admin_delete_rejected_user(
    user_id: int,
    authorization: str = Header(None),
    x_session_token: str = Header(None)
):
    """Permanently delete a rejected registration request (Administrator only)."""
    admin_session = _require_admin_session(authorization, x_session_token)

    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    if target["id"] == admin_session["user_id"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot delete your own active administrator account."
        )

    if target["is_admin"] and target["status"] == STATUS_APPROVED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active administrator accounts cannot be deleted."
        )

    if target["status"] != STATUS_REJECTED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only rejected registration requests can be permanently deleted."
        )

    deleted = delete_rejected_user(user_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unable to delete user account."
        )

    return {
        "deleted": True,
        "user_id": user_id,
        "message": f"Rejected registration '{target['username']}' permanently deleted.",
    }
