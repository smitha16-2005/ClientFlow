
import secrets
import hashlib
import hmac

from datetime import datetime
from pathlib import Path
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from itsdangerous import BadSignature, SignatureExpired
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from app.database import get_db, create_tables
from app.models import User, Client, FollowUp, Payment
from app.security import serializer
from app.mcp_server import mcp, mcp_app


# --------------------------------------------------
# PATHS
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


# --------------------------------------------------
# APPLICATION LIFESPAN
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    create_tables()

    async with mcp.session_manager.run():
        yield


# --------------------------------------------------
# FASTAPI CONFIGURATION
# --------------------------------------------------

app = FastAPI(
    title="ClientFlow API",
    description="Client and follow-up management for freelancers.",
    version="1.0.0",
    lifespan=lifespan,
)


# --------------------------------------------------
# MCP URL NORMALIZATION
# --------------------------------------------------

@app.middleware("http")
async def normalize_mcp_endpoint(request: Request, call_next):
    if request.scope["path"] == "/mcp":
        request.scope["path"] = "/mcp/"
        request.scope["raw_path"] = b"/mcp/"

    response = await call_next(request)
    return response


# --------------------------------------------------
# CORS
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

security = HTTPBearer()

TOKEN_MAX_AGE = 60 * 60 * 24


# --------------------------------------------------
# STATIC FRONTEND
# --------------------------------------------------

app.mount(
    "/static",
    StaticFiles(directory=str(STATIC_DIR)),
    name="static",
)


@app.get("/app")
def dashboard_page():
    return FileResponse(STATIC_DIR / "index.html")


# --------------------------------------------------
# MCP ENDPOINT
# --------------------------------------------------

app.mount("/mcp", mcp_app)


# --------------------------------------------------
# PASSWORD AND AUTHENTICATION
# --------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)

    hashed = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
    )

    return f"{salt.hex()}:{hashed.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, hash_hex = stored_hash.split(":")

        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)

        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError):
        return False


def create_access_token(user_id: int) -> str:
    return serializer.dumps({"user_id": user_id})


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    try:
        payload = serializer.loads(
            credentials.credentials,
            max_age=TOKEN_MAX_AGE,
        )

        user_id = payload.get("user_id")

    except (BadSignature, SignatureExpired):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired login token.",
        )

    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid login token.")

    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=401, detail="User not found.")

    return user


# --------------------------------------------------
# REQUEST SCHEMAS
# --------------------------------------------------

class RegisterInput(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)


class LoginInput(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ClientInput(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    email: Optional[EmailStr] = None
    company: Optional[str] = Field(default=None, max_length=150)
    notes: Optional[str] = Field(default=None, max_length=5000)


class FollowUpInput(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1, max_length=10000)
    due_date: datetime


class FollowUpUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    message: Optional[str] = Field(default=None, min_length=1, max_length=10000)
    due_date: Optional[datetime] = None
    status: Optional[str] = None


class PaymentInput(BaseModel):
    description: str = Field(min_length=1, max_length=200)
    amount: float = Field(gt=0, le=1000000000)
    due_date: Optional[datetime] = None


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "ClientFlow API is running.",
        "docs": "/docs",
        "app": "/app",
        "mcp": "/mcp/",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


# --------------------------------------------------
# AUTH ROUTES
# --------------------------------------------------

@app.post("/auth/register", status_code=201)
def register(data: RegisterInput, db: Session = Depends(get_db)):
    email = data.email.strip().lower()

    existing = db.query(User).filter(User.email == email).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Email is already registered.",
        )

    user = User(
        name=data.name.strip(),
        email=email,
        password_hash=hash_password(data.password),
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return {
        "message": "Account created successfully.",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
        },
    }


@app.post("/auth/login")
def login(data: LoginInput, db: Session = Depends(get_db)):
    email = data.email.strip().lower()

    user = db.query(User).filter(User.email == email).first()

    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password.",
        )

    return {
        "access_token": create_access_token(user.id),
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
        },
    }


@app.get("/auth/me")
def get_me(user: User = Depends(get_current_user)):
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
    }


# --------------------------------------------------
# CLIENT ROUTES
# --------------------------------------------------

@app.post("/clients", status_code=201)
def create_client(
    data: ClientInput,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    client = Client(
        owner_id=user.id,
        name=data.name.strip(),
        email=str(data.email).lower() if data.email else None,
        company=data.company.strip() if data.company else None,
        notes=data.notes,
    )

    db.add(client)
    db.commit()
    db.refresh(client)

    return {
        "id": client.id,
        "name": client.name,
        "email": client.email,
        "company": client.company,
        "notes": client.notes,
        "created_at": client.created_at,
    }


@app.get("/clients")
def list_clients(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    clients = (
        db.query(Client)
        .filter(Client.owner_id == user.id)
        .order_by(Client.created_at.desc())
        .all()
    )

    return [
        {
            "id": c.id,
            "name": c.name,
            "email": c.email,
            "company": c.company,
            "notes": c.notes,
            "created_at": c.created_at,
        }
        for c in clients
    ]


@app.get("/clients/{client_id}")
def get_client(
    client_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    client = db.query(Client).filter(
        Client.id == client_id,
        Client.owner_id == user.id,
    ).first()

    if not client:
        raise HTTPException(status_code=404, detail="Client not found.")

    return {
        "id": client.id,
        "name": client.name,
        "email": client.email,
        "company": client.company,
        "notes": client.notes,
        "created_at": client.created_at,
    }


@app.put("/clients/{client_id}")
def update_client(
    client_id: int,
    data: ClientInput,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    client = db.query(Client).filter(
        Client.id == client_id,
        Client.owner_id == user.id,
    ).first()

    if not client:
        raise HTTPException(status_code=404, detail="Client not found.")

    client.name = data.name.strip()
    client.email = str(data.email).lower() if data.email else None
    client.company = data.company.strip() if data.company else None
    client.notes = data.notes

    db.commit()
    db.refresh(client)

    return {"message": "Client updated.", "id": client.id}


@app.delete("/clients/{client_id}")
def delete_client(
    client_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    client = db.query(Client).filter(
        Client.id == client_id,
        Client.owner_id == user.id,
    ).first()

    if not client:
        raise HTTPException(status_code=404, detail="Client not found.")

    db.delete(client)
    db.commit()

    return {"message": "Client deleted."}


# --------------------------------------------------
# FOLLOW-UP ROUTES
# --------------------------------------------------

@app.post("/clients/{client_id}/followups", status_code=201)
def create_followup(
    client_id: int,
    data: FollowUpInput,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    client = db.query(Client).filter(
        Client.id == client_id,
        Client.owner_id == user.id,
    ).first()

    if not client:
        raise HTTPException(status_code=404, detail="Client not found.")

    followup = FollowUp(
        client_id=client.id,
        title=data.title.strip(),
        message=data.message,
        due_date=data.due_date,
        status="draft",
    )

    db.add(followup)
    db.commit()
    db.refresh(followup)

    return {
        "id": followup.id,
        "client_id": followup.client_id,
        "title": followup.title,
        "message": followup.message,
        "due_date": followup.due_date,
        "status": followup.status,
    }


@app.get("/followups")
def list_followups(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    results = (
        db.query(FollowUp, Client.name)
        .join(Client, FollowUp.client_id == Client.id)
        .filter(Client.owner_id == user.id)
        .order_by(FollowUp.due_date.asc())
        .all()
    )

    return [
        {
            "id": f.id,
            "client_id": f.client_id,
            "client_name": client_name,
            "title": f.title,
            "message": f.message,
            "due_date": f.due_date,
            "status": f.status,
            "completed_at": f.completed_at,
        }
        for f, client_name in results
    ]


@app.put("/followups/{followup_id}")
def update_followup(
    followup_id: int,
    data: FollowUpUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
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
        raise HTTPException(status_code=404, detail="Follow-up not found.")

    updates = data.model_dump(exclude_unset=True)

    if "status" in updates and updates["status"] not in {
        "draft", "scheduled", "completed", "cancelled"
    }:
        raise HTTPException(status_code=400, detail="Invalid follow-up status.")

    for field, value in updates.items():
        setattr(followup, field, value)

    if followup.status == "completed":
        followup.completed_at = datetime.utcnow()
    elif "status" in updates:
        followup.completed_at = None

    db.commit()

    return {"message": "Follow-up updated."}


@app.delete("/followups/{followup_id}")
def delete_followup(
    followup_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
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
        raise HTTPException(status_code=404, detail="Follow-up not found.")

    db.delete(followup)
    db.commit()

    return {"message": "Follow-up deleted."}


# --------------------------------------------------
# PAYMENT ROUTES
# --------------------------------------------------

@app.post("/clients/{client_id}/payments", status_code=201)
def create_payment(
    client_id: int,
    data: PaymentInput,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    client = db.query(Client).filter(
        Client.id == client_id,
        Client.owner_id == user.id,
    ).first()

    if not client:
        raise HTTPException(status_code=404, detail="Client not found.")

    payment = Payment(
        client_id=client.id,
        description=data.description.strip(),
        amount=data.amount,
        due_date=data.due_date,
        status="pending",
    )

    db.add(payment)
    db.commit()
    db.refresh(payment)

    return {
        "id": payment.id,
        "client_id": payment.client_id,
        "description": payment.description,
        "amount": payment.amount,
        "due_date": payment.due_date,
        "status": payment.status,
    }


@app.get("/payments")
def list_payments(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    results = (
        db.query(Payment, Client.name)
        .join(Client, Payment.client_id == Client.id)
        .filter(Client.owner_id == user.id)
        .order_by(Payment.created_at.desc())
        .all()
    )

    return [
        {
            "id": p.id,
            "client_id": p.client_id,
            "client_name": client_name,
            "description": p.description,
            "amount": p.amount,
            "status": p.status,
            "due_date": p.due_date,
            "paid_at": p.paid_at,
        }
        for p, client_name in results
    ]


@app.put("/payments/{payment_id}/mark-paid")
def mark_payment_paid(
    payment_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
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
        raise HTTPException(status_code=404, detail="Payment not found.")

    payment.status = "paid"
    payment.paid_at = datetime.utcnow()

    db.commit()

    return {"message": "Payment marked as paid."}


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.get("/dashboard")
def dashboard(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    clients = db.query(Client).filter(
        Client.owner_id == user.id
    ).all()

    client_ids = [client.id for client in clients]

    if not client_ids:
        return {
            "total_clients": 0,
            "pending_followups": 0,
            "overdue_followups": 0,
            "revenue_at_risk": 0,
            "paid_revenue": 0,
            "health_scores": [],
        }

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
        if f.due_date < now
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

        score = 100

        overdue_count = sum(
            1 for f in client_followups
            if f.status in ("draft", "scheduled")
            and f.due_date < now
        )

        score -= min(overdue_count * 15, 45)

        unpaid_count = sum(
            1 for p in client_payments
            if p.status == "pending"
        )

        score -= min(unpaid_count * 10, 30)

        if not client_followups and not client_payments:
            health_label = "Not enough activity"
            score_value = None
        else:
            score_value = max(0, score)

            if score_value >= 75:
                health_label = "Healthy"
            elif score_value >= 40:
                health_label = "Needs attention"
            else:
                health_label = "At risk"

        health_scores.append({
            "client_id": client.id,
            "client_name": client.name,
            "score": score_value,
            "status": health_label,
        })

    return {
        "total_clients": len(clients),
        "pending_followups": len(pending_followups),
        "overdue_followups": len(overdue_followups),
        "revenue_at_risk": round(revenue_at_risk, 2),
        "paid_revenue": round(paid_revenue, 2),
        "health_scores": health_scores,
    }
