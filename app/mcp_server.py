
import json
import os
import hmac

from datetime import datetime

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.transport_security import TransportSecuritySettings

from app.database import SessionLocal
from app.models import User, Client, FollowUp, Payment
from app.security import serializer

from itsdangerous import BadSignature, SignatureExpired


mcp = MCPServer("ClientFlow")

TOKEN_MAX_AGE = 60 * 60 * 24


# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

def get_authenticated_user(ctx: Context, db):
    # Read incoming HTTP headers safely
    raw_headers = ctx.headers or {}

    headers = {
        str(key).lower(): str(value)
        for key, value in raw_headers.items()
    }

    authorization = headers.get("authorization", "")

    # Safe diagnostic logging - NEVER print credentials
    configured_api_key = os.getenv("MCP_API_KEY")
    account_email = os.getenv("MCP_USER_EMAIL")

    token = ""

    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()

    key_matches = bool(
        configured_api_key
        and token
        and hmac.compare_digest(token, configured_api_key)
    )

    print("MCP AUTH DEBUG:", {
        "headers_received": sorted(headers.keys()),
        "authorization_present": bool(authorization),
        "bearer_present": bool(token),
        "api_key_configured": bool(configured_api_key),
        "key_matches": key_matches,
        "user_email_configured": bool(account_email),
    })

    if not token:
        raise ValueError(
            "Authorization Bearer header is missing. "
            "Check the Claude connector request headers."
        )

    # 1. Permanent MCP API key authentication
    if key_matches:

        if not account_email:
            raise ValueError(
                "MCP_USER_EMAIL is not configured."
            )

        user = db.query(User).filter(
            User.email == account_email.strip().lower()
        ).first()

        if not user:
            raise ValueError(
                "Configured ClientFlow account not found."
            )

        return user

    # 2. Existing 24-hour login-token authentication
    try:
        payload = serializer.loads(
            token,
            max_age=TOKEN_MAX_AGE
        )

        user_id = payload.get("user_id")

    except (BadSignature, SignatureExpired):
        raise ValueError(
            "Invalid or expired authentication token."
        )

    if user_id is None:
        raise ValueError("Invalid login token.")

    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise ValueError("ClientFlow account not found.")

    return user


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def serialize_datetime(value):
    return value.isoformat() if value else None


def parse_datetime(value: str):
    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, AttributeError):
        raise ValueError(
            "Invalid date. Use ISO 8601 format, "
            "e.g. 2026-12-01T10:00:00."
        )


# --------------------------------------------------
# CONNECTION TEST
# --------------------------------------------------

@mcp.tool()
def clientflow_ping() -> str:
    """Check whether the ClientFlow MCP server is connected."""
    return "ClientFlow MCP connection successful."


# --------------------------------------------------
# CLIENT TOOLS
# --------------------------------------------------

@mcp.tool()
def list_clients(ctx: Context) -> str:
    """List clients belonging to the authenticated freelancer."""

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        clients = (
            db.query(Client)
            .filter(Client.owner_id == user.id)
            .order_by(Client.created_at.desc())
            .all()
        )

        result = [
            {
                "id": c.id,
                "name": c.name,
                "email": c.email,
                "company": c.company,
                "notes": c.notes,
                "created_at": serialize_datetime(c.created_at),
            }
            for c in clients
        ]

        return json.dumps(result, ensure_ascii=False)


@mcp.tool()
def create_client(
    name: str,
    email: str = "",
    company: str = "",
    notes: str = "",
    ctx: Context = None,
) -> str:
    """Create a client in the authenticated freelancer's ClientFlow account."""

    if ctx is None:
        raise ValueError("Authentication context missing.")

    if not name.strip():
        raise ValueError("Client name is required.")

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        client = Client(
            owner_id=user.id,
            name=name.strip(),
            email=email.strip().lower() or None,
            company=company.strip() or None,
            notes=notes.strip() or None,
        )

        db.add(client)
        db.commit()
        db.refresh(client)

        return json.dumps({
            "message": "Client created successfully.",
            "id": client.id,
            "name": client.name,
            "email": client.email,
            "company": client.company,
        })


# --------------------------------------------------
# FOLLOW-UP TOOLS
# --------------------------------------------------

@mcp.tool()
def create_followup(
    client_id: int,
    title: str,
    message: str,
    due_date: str,
    ctx: Context = None,
) -> str:
    """Save a follow-up draft. This does not send an email."""

    if ctx is None:
        raise ValueError("Authentication context missing.")

    if not title.strip() or not message.strip():
        raise ValueError("Title and message are required.")

    parsed_due_date = parse_datetime(due_date)

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        client = db.query(Client).filter(
            Client.id == client_id,
            Client.owner_id == user.id,
        ).first()

        if not client:
            raise ValueError("Client not found in your account.")

        followup = FollowUp(
            client_id=client.id,
            title=title.strip(),
            message=message.strip(),
            due_date=parsed_due_date,
            status="draft",
        )

        db.add(followup)
        db.commit()
        db.refresh(followup)

        return json.dumps({
            "message": "Follow-up draft saved successfully.",
            "id": followup.id,
            "client_id": client.id,
            "client_name": client.name,
            "title": followup.title,
            "message": followup.message,
            "due_date": serialize_datetime(followup.due_date),
            "status": followup.status,
            "email_sent": False,
        })


@mcp.tool()
def list_followups(ctx: Context) -> str:
    """List follow-up drafts belonging to the authenticated freelancer."""

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        results = (
            db.query(FollowUp, Client.name)
            .join(Client, FollowUp.client_id == Client.id)
            .filter(Client.owner_id == user.id)
            .order_by(FollowUp.due_date.asc())
            .all()
        )

        followups = [
            {
                "id": f.id,
                "client_id": f.client_id,
                "client_name": client_name,
                "title": f.title,
                "message": f.message,
                "due_date": serialize_datetime(f.due_date),
                "status": f.status,
            }
            for f, client_name in results
        ]

        return json.dumps(followups, ensure_ascii=False)


@mcp.tool()
def update_followup(
    followup_id: int,
    title: str = "",
    message: str = "",
    due_date: str = "",
    status: str = "",
    ctx: Context = None,
) -> str:
    """Edit a saved follow-up belonging to the authenticated freelancer."""

    if ctx is None:
        raise ValueError("Authentication context missing.")

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        followup = (
            db.query(FollowUp)
            .join(Client, FollowUp.client_id == Client.id)
            .filter(
                FollowUp.id == followup_id,
                Client.owner_id == user.id,
            )
            .first()
        )

        if not followup:
            raise ValueError("Follow-up not found in your account.")

        if title:
            followup.title = title.strip()

        if message:
            followup.message = message.strip()

        if due_date:
            followup.due_date = parse_datetime(due_date)

        if status:
            if status not in {
                "draft", "scheduled", "completed", "cancelled"
            }:
                raise ValueError("Invalid follow-up status.")

            followup.status = status

            if status == "completed":
                followup.completed_at = datetime.utcnow()
            else:
                followup.completed_at = None

        db.commit()

        return json.dumps({
            "message": "Follow-up updated successfully.",
            "id": followup.id,
            "title": followup.title,
            "status": followup.status,
            "due_date": serialize_datetime(followup.due_date),
        })


# --------------------------------------------------
# PAYMENT TOOLS
# --------------------------------------------------

@mcp.tool()
def create_payment(
    client_id: int,
    description: str,
    amount: float,
    due_date: str = "",
    ctx: Context = None,
) -> str:
    """Record a pending payment for a client in the authenticated account."""

    if ctx is None:
        raise ValueError("Authentication context missing.")

    if amount <= 0 or amount > 1000000000:
        raise ValueError(
            "Payment amount must be greater than zero."
        )

    if not description.strip():
        raise ValueError("Payment description is required.")

    parsed_due_date = parse_datetime(due_date) if due_date else None

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        client = db.query(Client).filter(
            Client.id == client_id,
            Client.owner_id == user.id,
        ).first()

        if not client:
            raise ValueError("Client not found in your account.")

        payment = Payment(
            client_id=client.id,
            description=description.strip(),
            amount=amount,
            due_date=parsed_due_date,
            status="pending",
        )

        db.add(payment)
        db.commit()
        db.refresh(payment)

        return json.dumps({
            "message": "Payment recorded successfully.",
            "id": payment.id,
            "client_id": client.id,
            "client_name": client.name,
            "description": payment.description,
            "amount": payment.amount,
            "status": payment.status,
        })


@mcp.tool()
def mark_payment_paid(
    payment_id: int,
    ctx: Context,
) -> str:
    """Mark a payment as paid after the freelancer confirms receipt."""

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        payment = (
            db.query(Payment)
            .join(Client, Payment.client_id == Client.id)
            .filter(
                Payment.id == payment_id,
                Client.owner_id == user.id,
            )
            .first()
        )

        if not payment:
            raise ValueError("Payment not found in your account.")

        payment.status = "paid"
        payment.paid_at = datetime.utcnow()

        db.commit()

        return json.dumps({
            "message": "Payment marked as paid.",
            "payment_id": payment.id,
            "status": payment.status,
        })


# --------------------------------------------------
# DASHBOARD TOOL
# --------------------------------------------------

@mcp.tool()
def get_dashboard_summary(ctx: Context) -> str:
    """Get dashboard totals, outstanding payments and client health scores."""

    with SessionLocal() as db:
        user = get_authenticated_user(ctx, db)

        clients = db.query(Client).filter(
            Client.owner_id == user.id
        ).all()

        client_ids = [c.id for c in clients]

        if not client_ids:
            return json.dumps({
                "total_clients": 0,
                "pending_followups": 0,
                "overdue_followups": 0,
                "revenue_at_risk": 0,
                "paid_revenue": 0,
                "health_scores": [],
            })

        followups = db.query(FollowUp).filter(
            FollowUp.client_id.in_(client_ids)
        ).all()

        payments = db.query(Payment).filter(
            Payment.client_id.in_(client_ids)
        ).all()

        now = datetime.utcnow()

        pending_followups = [
            f for f in followups
            if f.status in ("draft", "scheduled")
        ]

        overdue_followups = [
            f for f in pending_followups
            if f.due_date.replace(tzinfo=None) < now
        ]

        revenue_at_risk = sum(
            p.amount for p in payments
            if p.status == "pending"
        )

        paid_revenue = sum(
            p.amount for p in payments
            if p.status == "paid"
        )

        health_scores = []

        for client in clients:
            client_followups = [
                f for f in followups
                if f.client_id == client.id
            ]

            client_payments = [
                p for p in payments
                if p.client_id == client.id
            ]

            overdue_count = sum(
                1 for f in client_followups
                if f.status in ("draft", "scheduled")
                and f.due_date.replace(tzinfo=None) < now
            )

            unpaid_count = sum(
                1 for p in client_payments
                if p.status == "pending"
            )

            if not client_followups and not client_payments:
                score_value = None
                health_label = "Not enough activity"
            else:
                score = max(
                    0,
                    100
                    - min(overdue_count * 15, 45)
                    - min(unpaid_count * 10, 30),
                )

                score_value = score

                if score >= 75:
                    health_label = "Healthy"
                elif score >= 40:
                    health_label = "Needs attention"
                else:
                    health_label = "At risk"

            health_scores.append({
                "client_id": client.id,
                "client_name": client.name,
                "score": score_value,
                "status": health_label,
            })

        return json.dumps({
            "total_clients": len(clients),
            "pending_followups": len(pending_followups),
            "overdue_followups": len(overdue_followups),
            "revenue_at_risk": round(revenue_at_risk, 2),
            "paid_revenue": round(paid_revenue, 2),
            "health_scores": health_scores,
        }, ensure_ascii=False)


# --------------------------------------------------
# STREAMABLE HTTP
# --------------------------------------------------

transport_security = TransportSecuritySettings(
    allowed_hosts=[
        "clientflow-mpg9.onrender.com",
        "clientflow-mpg9.onrender.com:*",
        "localhost:*",
        "127.0.0.1:*",
    ],
    allowed_origins=[
        "https://clientflow-mpg9.onrender.com",
        "http://localhost:*",
        "http://127.0.0.1:*",
    ],
)

mcp_app = mcp.streamable_http_app(
    streamable_http_path="/",
    stateless_http=True,
    json_response=True,
    transport_security=transport_security,
)
