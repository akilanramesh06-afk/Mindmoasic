"""
MindMosaic – Complete FastAPI Backend (MySQL)
=============================================

SETUP
-----
1. pip install fastapi uvicorn sqlmodel pymysql cryptography \\
               pydantic[email] passlib[bcrypt] pyjwt python-multipart

2. mysql -u root -p < setup.sql

3. Copy .env.example → .env and fill in values

4. uvicorn backend:app --reload --port 8000

ENDPOINTS
---------
POST   /auth/register          Register new user
POST   /auth/login             Login → JWT
POST   /auth/logout            Invalidate (client-side token drop)
GET    /auth/me                Current user profile
PUT    /auth/profile           Update name / bio / avatar_url
POST   /auth/change-password   Change password (requires old password)

POST   /checkin                Quick mood + note check-in
POST   /journal                Create journal entry
GET    /journal                List journal entries (paginated)
GET    /journal/{id}           Get single entry
PUT    /journal/{id}           Update entry
DELETE /journal/{id}           Delete entry

POST   /sessions/start         Start therapy session
POST   /sessions/{id}/complete Complete session
GET    /sessions/{id}/plan     Get micro-plan for session

POST   /fragments/analyze      Analyze text → mood fragments

GET    /analytics/weekly       Weekly emotion summary
GET    /analytics/mood-history Mood trend data (n days)
GET    /analytics/streak       Current journaling streak

POST   /safety/assess          Safety risk check

POST   /upload                 Upload file attachment
POST   /dev/seed               Seed demo user
"""
from __future__ import annotations
from dotenv import load_dotenv   # ← ADD THIS
load_dotenv()                    # ← ADD THIS


import os
import uuid
import json
import secrets
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any

import jwt
from fastapi import (
    FastAPI, Depends, HTTPException, status,
    UploadFile, File, Query
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from sqlmodel import (
    SQLModel, Field as SQLField,
    create_engine, Session, select, Relationship, col
)
from sqlalchemy import text as sa_text, Column, Text
from passlib.context import CryptContext

# ──────────────────────────────────────────────────────────────
# Config
# ──────────────────────────────────────────────────────────────
APP_NAME    = "MindMosaic"
JWT_ALG     = "HS256"
JWT_EXP_MIN = 60 * 24 * 7          # 7 days

SECRET  = os.getenv("MM_SECRET", "dev-secret-change-me")
DB_URL  = os.getenv(
    "MM_DB",
    "mysql+pymysql://root:password@localhost:3306/mindmosaic?charset=utf8mb4"
)
UPLOAD_DIR = os.getenv("MM_UPLOAD_DIR", "uploads")

pwd_ctx     = CryptContext(schemes=["bcrypt"], deprecated="auto")
auth_scheme = HTTPBearer()
engine      = create_engine(
    DB_URL,
    echo=False,
    pool_pre_ping=True,
    pool_recycle=3600,
    connect_args={"connect_timeout": 10},
)

# ──────────────────────────────────────────────────────────────
# ORM Models
# ──────────────────────────────────────────────────────────────
class User(SQLModel, table=True):
    __tablename__ = "users"

    id            : Optional[int] = SQLField(default=None, primary_key=True)
    email         : str            = SQLField(index=True, unique=True, max_length=255)
    name          : str            = SQLField(max_length=120)
    password_hash : str            = SQLField(max_length=255)
    avatar_url    : Optional[str]  = SQLField(default=None, max_length=500)
    bio           : Optional[str]  = SQLField(default=None)
    created_at    : datetime       = SQLField(default_factory=datetime.utcnow)
    updated_at    : datetime       = SQLField(default_factory=datetime.utcnow)

    journals : List["JournalEntry"]   = Relationship(back_populates="author")
    sessions : List["TherapySession"] = Relationship(back_populates="user")


class TherapySession(SQLModel, table=True):
    __tablename__ = "therapy_sessions"

    id           : Optional[int]     = SQLField(default=None, primary_key=True)
    user_id      : int                = SQLField(foreign_key="users.id", index=True)
    started_at   : datetime           = SQLField(default_factory=datetime.utcnow)
    completed_at : Optional[datetime] = None
    goal         : Optional[str]      = SQLField(default=None, max_length=500)
    micro_plan   : Optional[str]      = SQLField(default=None)

    user      : User                 = Relationship(back_populates="sessions")
    fragments : List["MoodFragment"] = Relationship(back_populates="session")


class MoodFragment(SQLModel, table=True):
    __tablename__ = "mood_fragments"

    id                   : Optional[int] = SQLField(default=None, primary_key=True)
    session_id           : int            = SQLField(foreign_key="therapy_sessions.id", index=True)
    emotion              : str            = SQLField(max_length=80)
    confidence           : float
    evidence             : str            = SQLField(max_length=500)
    suggested_micro_step : Optional[str]  = SQLField(default=None, max_length=500)

    session : TherapySession = Relationship(back_populates="fragments")


class JournalEntry(SQLModel, table=True):
    __tablename__ = "journal_entries"

    id         : Optional[int] = SQLField(default=None, primary_key=True)
    user_id    : int            = SQLField(foreign_key="users.id", index=True)
    created_at : datetime       = SQLField(default_factory=datetime.utcnow)
    updated_at : datetime       = SQLField(default_factory=datetime.utcnow)
    text       : str            = SQLField(sa_column=Column(Text))
    mood       : Optional[int]  = SQLField(default=None)
    tags       : Optional[str]  = SQLField(default=None, max_length=300)
    sentiment  : Optional[str]  = SQLField(default=None, max_length=80)
    is_private : bool           = SQLField(default=True)

    author : User = Relationship(back_populates="journals")


class PasswordResetToken(SQLModel, table=True):
    __tablename__ = "password_reset_tokens"

    id         : Optional[int] = SQLField(default=None, primary_key=True)
    user_id    : int            = SQLField(foreign_key="users.id", index=True)
    token      : str            = SQLField(unique=True, max_length=255)
    expires_at : datetime
    used       : bool           = SQLField(default=False)
    created_at : datetime       = SQLField(default_factory=datetime.utcnow)


# ──────────────────────────────────────────────────────────────
# Pydantic Schemas
# ──────────────────────────────────────────────────────────────
class RegisterIn(BaseModel):
    email    : EmailStr
    name     : str
    password : str = Field(min_length=8)

class LoginIn(BaseModel):
    email    : EmailStr
    password : str

class TokenOut(BaseModel):
    access_token : str
    token_type   : str = "bearer"
    user         : dict

class ProfileUpdate(BaseModel):
    name       : Optional[str] = None
    bio        : Optional[str] = None
    avatar_url : Optional[str] = None

class ChangePasswordIn(BaseModel):
    old_password : str
    new_password : str = Field(min_length=8)

class CheckInIn(BaseModel):
    mood : int  = Field(ge=1, le=10)
    note : Optional[str] = None

class JournalIn(BaseModel):
    text       : str
    mood       : Optional[int]       = Field(default=None, ge=1, le=10)
    tags       : Optional[List[str]] = None
    is_private : bool                = True

class JournalUpdate(BaseModel):
    text       : Optional[str]       = None
    mood       : Optional[int]       = Field(default=None, ge=1, le=10)
    tags       : Optional[List[str]] = None

class StartSessionIn(BaseModel):
    goal : Optional[str] = None

class AnalyzeIn(BaseModel):
    text       : str
    session_id : Optional[int] = None

class FragmentOut(BaseModel):
    id                   : int
    emotion              : str
    confidence           : float
    evidence             : str
    suggested_micro_step : Optional[str]

class SafetyIn(BaseModel):
    text : str

class SafetyOut(BaseModel):
    risk             : str
    score            : float
    reasons          : List[str]
    immediate_actions : List[str]


# ──────────────────────────────────────────────────────────────
# DB helpers
# ──────────────────────────────────────────────────────────────
def create_db():
    SQLModel.metadata.create_all(engine)

def get_db():
    with Session(engine) as s:
        yield s

def hash_pw(p: str) -> str:
    return pwd_ctx.hash(p)

def verify_pw(p: str, h: str) -> bool:
    return pwd_ctx.verify(p, h)

def make_jwt(user_id: int) -> str:
    now = datetime.utcnow()
    payload = {
        "sub": str(user_id),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=JWT_EXP_MIN)).timestamp()),
    }
    return jwt.encode(payload, SECRET, algorithm=JWT_ALG)

def current_user(
    creds : HTTPAuthorizationCredentials = Depends(auth_scheme),
    db    : Session = Depends(get_db),
) -> User:
    try:
        payload = jwt.decode(creds.credentials, SECRET, algorithms=[JWT_ALG])
        uid = int(payload["sub"])
    except Exception:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")
    user = db.get(User, uid)
    if not user:
        raise HTTPException(401, "User not found")
    return user

def user_to_dict(u: User) -> dict:
    return {
        "id"        : u.id,
        "email"     : u.email,
        "name"      : u.name,
        "bio"       : u.bio,
        "avatar_url": u.avatar_url,
        "created_at": u.created_at.isoformat(),
    }


# ──────────────────────────────────────────────────────────────
# AI Engine
# ──────────────────────────────────────────────────────────────
class AIEngine:
    LEXICON: Dict[str, Dict[str, float]] = {
        "anxiety": {
            "anxious":1.0,"worried":0.9,"overthinking":0.9,"nervous":0.8,
            "panic":1.0,"fear":0.85,"scared":0.8,"uneasy":0.7,"restless":0.75,
        },
        "sadness": {
            "sad":1.0,"down":0.7,"tired":0.5,"lonely":0.9,"cry":1.0,
            "depressed":1.0,"hopeless":1.0,"grief":0.95,"miss":0.65,"empty":0.85,
        },
        "stress": {
            "stress":1.0,"deadline":0.9,"exam":0.7,"overwhelmed":1.0,
            "burnout":1.0,"pressure":0.85,"busy":0.6,"exhausted":0.8,"behind":0.65,
        },
        "anger": {
            "angry":1.0,"irritated":0.8,"frustrated":0.9,"hate":0.9,
            "rage":1.0,"annoyed":0.75,"furious":1.0,"mad":0.8,"unfair":0.7,
        },
        "shame": {
            "ashamed":1.0,"embarrassed":0.9,"guilty":1.0,
            "worthless":1.0,"failure":0.9,"stupid":0.8,"loser":0.85,
        },
        "hope": {
            "hope":1.0,"excited":0.9,"grateful":1.0,"proud":0.8,
            "happy":0.85,"joy":0.9,"looking forward":1.0,"better":0.6,"optimistic":0.9,
        },
        "confusion": {
            "confused":1.0,"lost":0.8,"uncertain":0.85,"unsure":0.8,
            "don't know":0.9,"unclear":0.75,"overwhelmed":0.6,
        },
    }

    MICRO_STEPS: Dict[str, str] = {
        "anxiety"   : "Try 4-7-8 breathing for 2 minutes, then write one concrete worry you can act on tomorrow.",
        "sadness"   : "Step outside for 5 minutes of daylight and send a quick 'thinking of you' message to a friend.",
        "stress"    : "Pick a single 25-minute task, set a timer, silence notifications, and start with just one sentence.",
        "anger"     : "Take a 90-second pause: name the trigger, then choose one non-escalating response.",
        "shame"     : "Write 3 things you did well this week—no matter how small. Shame shrinks with evidence.",
        "hope"      : "Channel this energy: write down one goal and one tiny action you can take before tonight.",
        "confusion" : "List what you know for certain, then circle the one unclear thing that matters most right now.",
    }

    COLORS: Dict[str, str] = {
        "anxiety"  : "#f4a261",
        "sadness"  : "#74b3ce",
        "stress"   : "#e07a5f",
        "anger"    : "#e63946",
        "shame"    : "#9b72cf",
        "hope"     : "#52b788",
        "confusion": "#adb5bd",
        "neutral"  : "#ced4da",
    }

    def analyze(self, text: str) -> List[dict]:
        lower  = text.lower()
        scores : Dict[str, float] = {}
        hits   : Dict[str, List[str]] = {}

        for emotion, lexicon in self.LEXICON.items():
            total = 0.0
            found : List[str] = []
            for phrase, weight in lexicon.items():
                if phrase in lower:
                    total += weight
                    found.append(phrase)
            if total > 0:
                scores[emotion] = total
                hits[emotion]   = found

        if not scores:
            return [{
                "emotion"            : "neutral",
                "confidence"         : 1.0,
                "evidence"           : "No strong emotional signals detected.",
                "suggested_micro_step": "Continue journaling — patterns emerge over time.",
                "color"              : self.COLORS["neutral"],
            }]

        max_score = max(scores.values())
        results   = []
        for emo, score in sorted(scores.items(), key=lambda x: -x[1]):
            conf = round(min(score / max(max_score, 1), 1.0), 3)
            results.append({
                "emotion"            : emo,
                "confidence"         : conf,
                "evidence"           : f"Detected: {', '.join(hits[emo])}",
                "suggested_micro_step": self.MICRO_STEPS.get(emo),
                "color"              : self.COLORS.get(emo, "#adb5bd"),
            })
        return results[:4]

    def safety(self, text: str) -> dict:
        lower = text.lower()
        HIGH  = {"suicid","kill myself","end my life","want to die","self-harm","cut myself","not worth living"}
        MED   = {"hopeless","worthless","can't go on","no point","give up","no reason to live"}

        if any(w in lower for w in HIGH):
            return {
                "risk" : "high",
                "score": 0.92,
                "reasons": ["High-risk crisis language detected"],
                "immediate_actions": [
                    "Contact iCall immediately: 9152987821",
                    "Reach out to Vandrevala Foundation: 1860-2662-345 (24/7)",
                    "Tell a trusted friend, family member, or campus counsellor right now",
                    "Visit your nearest emergency services if you are in immediate danger",
                ],
            }
        if any(w in lower for w in MED):
            return {
                "risk" : "medium",
                "score": 0.52,
                "reasons": ["Significant distress indicators present"],
                "immediate_actions": [
                    "Book a campus counselling appointment today",
                    "Use the breathing exercise from your last session",
                    "Talk to someone you trust about how you're feeling",
                ],
            }
        return {
            "risk" : "low",
            "score": 0.05,
            "reasons": [],
            "immediate_actions": ["Keep checking in regularly — you're doing great."],
        }

    def streak(self, entries: List[Any]) -> int:
        """Calculate current consecutive-day journaling streak."""
        if not entries:
            return 0
        dates = sorted({e.created_at.date() for e in entries}, reverse=True)
        today = datetime.utcnow().date()
        streak = 0
        check  = today
        for d in dates:
            if d == check:
                streak += 1
                check  -= timedelta(days=1)
            elif d < check:
                break
        return streak


ai = AIEngine()


# ──────────────────────────────────────────────────────────────
# App
# ──────────────────────────────────────────────────────────────
app = FastAPI(title=APP_NAME, version="2.0.0", docs_url="/docs")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    create_db()
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    print(f"[{APP_NAME}] Ready. DB: {DB_URL.split('@')[-1]}")


# ──────────────────────────────────────────────────────────────
# Health
# ──────────────────────────────────────────────────────────────
@app.get("/health", tags=["system"])
def health(db: Session = Depends(get_db)):
    try:
        db.exec(sa_text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "db": db_ok, "time": datetime.utcnow().isoformat()}


# ──────────────────────────────────────────────────────────────
# Auth
# ──────────────────────────────────────────────────────────────
@app.post("/auth/register", response_model=TokenOut, tags=["auth"])
def register(data: RegisterIn, db: Session = Depends(get_db)):
    if db.exec(select(User).where(User.email == data.email)).first():
        raise HTTPException(400, "Email already registered")
    user = User(
        email        =data.email,
        name         =data.name,
        password_hash=hash_pw(data.password),
    )
    db.add(user); db.commit(); db.refresh(user)
    return TokenOut(access_token=make_jwt(user.id), user=user_to_dict(user))


@app.post("/auth/login", response_model=TokenOut, tags=["auth"])
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.exec(select(User).where(User.email == data.email)).first()
    if not user or not verify_pw(data.password, user.password_hash):
        raise HTTPException(401, "Invalid credentials")
    return TokenOut(access_token=make_jwt(user.id), user=user_to_dict(user))


@app.get("/auth/me", tags=["auth"])
def me(user: User = Depends(current_user)):
    return user_to_dict(user)


@app.put("/auth/profile", tags=["auth"])
def update_profile(
    data : ProfileUpdate,
    user : User    = Depends(current_user),
    db   : Session = Depends(get_db),
):
    if data.name       is not None: user.name       = data.name
    if data.bio        is not None: user.bio        = data.bio
    if data.avatar_url is not None: user.avatar_url = data.avatar_url
    user.updated_at = datetime.utcnow()
    db.add(user); db.commit(); db.refresh(user)
    return user_to_dict(user)


@app.post("/auth/change-password", tags=["auth"])
def change_password(
    data : ChangePasswordIn,
    user : User    = Depends(current_user),
    db   : Session = Depends(get_db),
):
    if not verify_pw(data.old_password, user.password_hash):
        raise HTTPException(400, "Old password is incorrect")
    user.password_hash = hash_pw(data.new_password)
    user.updated_at    = datetime.utcnow()
    db.add(user); db.commit()
    return {"detail": "Password updated successfully"}


# ──────────────────────────────────────────────────────────────
# Check-in (quick mood log)
# ──────────────────────────────────────────────────────────────
@app.post("/checkin", tags=["journal"])
def quick_checkin(
    payload : CheckInIn,
    user    : User    = Depends(current_user),
    db      : Session = Depends(get_db),
):
    text_content = payload.note or f"Mood check-in: {payload.mood}/10"
    sentiment = str(payload.mood)
    if payload.note and len(payload.note) > 10:
        frags     = ai.analyze(payload.note)
        sentiment = frags[0]["emotion"] if frags else str(payload.mood)

    entry = JournalEntry(
        user_id  =user.id,
        text     =text_content,
        mood     =payload.mood,
        tags     ="checkin",
        sentiment=sentiment,
    )
    db.add(entry); db.commit(); db.refresh(entry)
    return {"id": entry.id, "created_at": entry.created_at, "sentiment": entry.sentiment}


# ──────────────────────────────────────────────────────────────
# Journal CRUD
# ──────────────────────────────────────────────────────────────
@app.post("/journal", tags=["journal"])
def create_journal(
    payload : JournalIn,
    user    : User    = Depends(current_user),
    db      : Session = Depends(get_db),
):
    frags     = ai.analyze(payload.text)
    sentiment = frags[0]["emotion"] if frags else "neutral"
    tags      = ",".join(payload.tags) if payload.tags else None
    entry = JournalEntry(
        user_id   =user.id,
        text      =payload.text,
        mood      =payload.mood,
        tags      =tags,
        sentiment =sentiment,
        is_private=payload.is_private,
    )
    db.add(entry); db.commit(); db.refresh(entry)
    return {
        "id"       : entry.id,
        "sentiment": entry.sentiment,
        "tags"     : payload.tags or [],
        "fragments": frags[:2],
    }


@app.get("/journal", tags=["journal"])
def list_journals(
    page  : int = Query(default=1, ge=1),
    limit : int = Query(default=20, le=100),
    user  : User    = Depends(current_user),
    db    : Session = Depends(get_db),
):
    offset = (page - 1) * limit
    rows   = db.exec(
        select(JournalEntry)
        .where(JournalEntry.user_id == user.id)
        .order_by(col(JournalEntry.created_at).desc())
        .offset(offset).limit(limit)
    ).all()
    return [_journal_dict(j) for j in rows]


@app.get("/journal/{entry_id}", tags=["journal"])
def get_journal(
    entry_id : int,
    user     : User    = Depends(current_user),
    db       : Session = Depends(get_db),
):
    entry = db.get(JournalEntry, entry_id)
    if not entry or entry.user_id != user.id:
        raise HTTPException(404, "Entry not found")
    return _journal_dict(entry)


@app.put("/journal/{entry_id}", tags=["journal"])
def update_journal(
    entry_id : int,
    payload  : JournalUpdate,
    user     : User    = Depends(current_user),
    db       : Session = Depends(get_db),
):
    entry = db.get(JournalEntry, entry_id)
    if not entry or entry.user_id != user.id:
        raise HTTPException(404, "Entry not found")
    if payload.text is not None:
        entry.text      = payload.text
        frags           = ai.analyze(payload.text)
        entry.sentiment = frags[0]["emotion"] if frags else entry.sentiment
    if payload.mood is not None:
        entry.mood = payload.mood
    if payload.tags is not None:
        entry.tags = ",".join(payload.tags)
    entry.updated_at = datetime.utcnow()
    db.add(entry); db.commit(); db.refresh(entry)
    return _journal_dict(entry)


@app.delete("/journal/{entry_id}", tags=["journal"])
def delete_journal(
    entry_id : int,
    user     : User    = Depends(current_user),
    db       : Session = Depends(get_db),
):
    entry = db.get(JournalEntry, entry_id)
    if not entry or entry.user_id != user.id:
        raise HTTPException(404, "Entry not found")
    db.delete(entry); db.commit()
    return {"detail": "Deleted"}


def _journal_dict(j: JournalEntry) -> dict:
    return {
        "id"        : j.id,
        "created_at": j.created_at.isoformat(),
        "updated_at": j.updated_at.isoformat(),
        "text"      : j.text,
        "mood"      : j.mood,
        "tags"      : j.tags.split(",") if j.tags else [],
        "sentiment" : j.sentiment,
        "is_private": j.is_private,
    }


# ──────────────────────────────────────────────────────────────
# Therapy Sessions
# ──────────────────────────────────────────────────────────────
@app.post("/sessions/start", tags=["sessions"])
def start_session(
    payload : StartSessionIn,
    user    : User    = Depends(current_user),
    db      : Session = Depends(get_db),
):
    sess = TherapySession(user_id=user.id, goal=payload.goal)
    db.add(sess); db.commit(); db.refresh(sess)
    return {"session_id": sess.id, "started_at": sess.started_at, "goal": sess.goal}


@app.post("/sessions/{session_id}/complete", tags=["sessions"])
def complete_session(
    session_id : int,
    user       : User    = Depends(current_user),
    db         : Session = Depends(get_db),
):
    sess = db.get(TherapySession, session_id)
    if not sess or sess.user_id != user.id:
        raise HTTPException(404, "Session not found")
    sess.completed_at = datetime.utcnow()
    db.add(sess); db.commit()
    return {"session_id": sess.id, "completed_at": sess.completed_at}


@app.get("/sessions/{session_id}/plan", tags=["sessions"])
def build_plan(
    session_id : int,
    user       : User    = Depends(current_user),
    db         : Session = Depends(get_db),
):
    sess = db.get(TherapySession, session_id)
    if not sess or sess.user_id != user.id:
        raise HTTPException(404, "Session not found")
    frags = db.exec(
        select(MoodFragment).where(MoodFragment.session_id == session_id)
    ).all()
    if not frags:
        raise HTTPException(400, "No fragments yet for this session")
    steps = [
        f"{i+1}. {f.suggested_micro_step}"
        for i, f in enumerate(frags[:5]) if f.suggested_micro_step
    ]
    plan = {
        "session_id": session_id,
        "goal"      : sess.goal,
        "steps"     : steps,
        "nudge"     : "Try 1–2 steps today. Small is sustainable.",
    }
    sess.micro_plan = json.dumps(plan)
    db.add(sess); db.commit()
    return plan


# ──────────────────────────────────────────────────────────────
# Fragment Analysis
# ──────────────────────────────────────────────────────────────
@app.post("/fragments/analyze", response_model=List[FragmentOut], tags=["analysis"])
def analyze_text(
    payload : AnalyzeIn,
    user    : User    = Depends(current_user),
    db      : Session = Depends(get_db),
):
    sess: Optional[TherapySession] = None
    if payload.session_id:
        sess = db.get(TherapySession, payload.session_id)
        if not sess or sess.user_id != user.id:
            raise HTTPException(404, "Session not found")

    frags = ai.analyze(payload.text)
    out   : List[FragmentOut] = []

    if sess:
        for f in frags:
            mf = MoodFragment(
                session_id          =sess.id,
                emotion             =f["emotion"],
                confidence          =float(f["confidence"]),
                evidence            =f["evidence"],
                suggested_micro_step=f.get("suggested_micro_step"),
            )
            db.add(mf); db.flush()
            out.append(FragmentOut(
                id=mf.id, emotion=mf.emotion, confidence=mf.confidence,
                evidence=mf.evidence, suggested_micro_step=mf.suggested_micro_step,
            ))
        db.commit()
    else:
        for f in frags:
            out.append(FragmentOut(
                id=-1, emotion=f["emotion"], confidence=f["confidence"],
                evidence=f["evidence"], suggested_micro_step=f.get("suggested_micro_step"),
            ))
    return out


# ──────────────────────────────────────────────────────────────
# Analytics
# ──────────────────────────────────────────────────────────────
@app.get("/analytics/weekly", tags=["analytics"])
def weekly_overview(
    user : User    = Depends(current_user),
    db   : Session = Depends(get_db),
):
    since   = datetime.utcnow() - timedelta(days=7)
    entries = db.exec(
        select(JournalEntry)
        .where(JournalEntry.user_id == user.id)
        .where(col(JournalEntry.created_at) >= since)
        .order_by(col(JournalEntry.created_at).asc())
    ).all()

    counts   : Dict[str, int]   = {}
    mood_sum : float = 0.0
    mood_cnt : int   = 0
    for j in entries:
        emo          = j.sentiment or "neutral"
        counts[emo]  = counts.get(emo, 0) + 1
        if j.mood:
            mood_sum += j.mood; mood_cnt += 1

    return {
        "since"         : since.isoformat(),
        "total_entries" : len(entries),
        "emotion_counts": counts,
        "avg_mood"      : round(mood_sum / mood_cnt, 1) if mood_cnt else None,
        "streak"        : ai.streak(entries),
    }


@app.get("/analytics/mood-history", tags=["analytics"])
def mood_history(
    days : int = Query(default=30, ge=1, le=365),
    user : User    = Depends(current_user),
    db   : Session = Depends(get_db),
):
    since = datetime.utcnow() - timedelta(days=days)
    rows  = db.exec(
        select(JournalEntry)
        .where(JournalEntry.user_id == user.id)
        .where(col(JournalEntry.created_at) >= since)
        .where(JournalEntry.mood.isnot(None))   # type: ignore[union-attr]
        .order_by(col(JournalEntry.created_at).asc())
    ).all()
    return [
        {
            "date"     : r.created_at.strftime("%b %d"),
            "mood"     : r.mood,
            "sentiment": r.sentiment,
        }
        for r in rows
    ]


@app.get("/analytics/streak", tags=["analytics"])
def journaling_streak(
    user : User    = Depends(current_user),
    db   : Session = Depends(get_db),
):
    entries = db.exec(
        select(JournalEntry)
        .where(JournalEntry.user_id == user.id)
        .order_by(col(JournalEntry.created_at).desc())
        .limit(60)
    ).all()
    return {"streak": ai.streak(entries), "total_entries": len(entries)}


# ──────────────────────────────────────────────────────────────
# Safety
# ──────────────────────────────────────────────────────────────
@app.post("/safety/assess", response_model=SafetyOut, tags=["safety"])
def safety_check(payload: SafetyIn):
    return ai.safety(payload.text)


# ──────────────────────────────────────────────────────────────
# File upload
# ──────────────────────────────────────────────────────────────
@app.post("/upload", tags=["misc"])
def upload_file(
    file : UploadFile = File(...),
    user : User = Depends(current_user),
):
    ext   = os.path.splitext(file.filename or "file")[1]
    fname = f"{UPLOAD_DIR}/{uuid.uuid4()}{ext}"
    with open(fname, "wb") as f:
        f.write(file.file.read())
    return {"stored_as": fname, "original_name": file.filename}


# ──────────────────────────────────────────────────────────────
# Dev seed
# ──────────────────────────────────────────────────────────────
@app.post("/dev/seed", tags=["dev"])
def seed_demo(db: Session = Depends(get_db)):
    if db.exec(select(User).where(User.email == "demo@mindmosaic.app")).first():
        return {"detail": "already seeded"}
    u = User(
        email        ="demo@mindmosaic.app",
        name         ="Demo Student",
        password_hash=hash_pw("password123"),
        bio          ="This is the demo account for MindMosaic.",
    )
    db.add(u); db.commit(); db.refresh(u)
    return {"email": u.email, "password": "password123"}
