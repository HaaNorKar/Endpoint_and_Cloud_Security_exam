import os
import logging

from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
import sentry_sdk

# Local imports:
# - engine/get_db: DB connection + dependency that yields a Session
# - Base/User/Note: ORM models
# - schemas: request/response validation via Pydantic
# - security: password hashing + JWT creation + auth dependency
# - crypto_utils: symmetric encryption helpers for notes
from .db import engine, get_db
from .models import Base, User, Note
from .schemas import (
    RegisterRequest, RegisterResponse,
    LoginRequest, LoginResponse,
    CheckLoginResponse,
    UpdateUserRequest, MessageResponse,
    NoteCreateRequest, NoteListResponse, NoteDetailResponse, NoteGetRequest, NoteUpdateRequest
)
from .security import hash_password, verify_password, create_access_token, require_user_email
from .crypto_utils import encrypt_note, decrypt_note, new_salt

# ----------------------------
# Logging configuration
# ----------------------------
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s %(message)s"
)
logger = logging.getLogger("mc101")

# ----------------------------
# Optional Sentry error monitoring
# (Disabled automatically if DSN is empty)
# ----------------------------
SENTRY_DSN = os.getenv("SENTRY_DSN", "").strip()
if SENTRY_DSN:
    sentry_sdk.init(dsn=SENTRY_DSN, traces_sample_rate=0.1)
    logger.info("Sentry enabled")
else:
    logger.info("Sentry disabled (no DSN provided)")

# ----------------------------
# App-wide encryption secret for notes that do NOT use a custom password
# (For the exam: set this in .env in real use; fallback exists for convenience)
# ----------------------------
APP_ENC_SECRET = os.getenv("APP_ENC_SECRET", "change_me")

# ----------------------------
# FastAPI application
# ----------------------------
app = FastAPI(
    title="Endpoint and Cloud Security exam - Task A",
    version="1.0.0",
    docs_url="/mc101docs",   # Swagger UI available here
    redoc_url=None
)

# Create DB tables at startup if they don't exist.
# For production you'd typically use migrations (Alembic),
# but for an exam/demo this is acceptable and simple.
Base.metadata.create_all(bind=engine)

# ----------------------------
# Health endpoint (used for VM/CI/CD checks in Task B too)
# ----------------------------
@app.get("/health")
def health():
    return {"status": "ok"}

# ----------------------------
# User endpoints
# ----------------------------
@app.post("/api/v1/users/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    # Prevent duplicate accounts by email
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    # Store only the password hash (never store raw passwords)
    user = User(
        name=payload.name,
        email=str(payload.email),
        username=payload.username,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return RegisterResponse(message="registered", user_id=user.id)

@app.post("/api/v1/users/login", response_model=LoginResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    # Look up user by email and verify password hash
    user = db.query(User).filter(User.email == str(payload.email)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Issue a JWT access token (client uses this as "Bearer <token>" on protected endpoints)
    token = create_access_token(user.email)
    return LoginResponse(access_token=token)

@app.get("/api/v1/users/check-login", response_model=CheckLoginResponse)
def check_login(user_email: str = Depends(require_user_email)):
    # require_user_email is an auth dependency that:
    # - reads Authorization: Bearer <token>
    # - validates JWT
    # - returns the email inside the token (subject)
    return CheckLoginResponse(authenticated=True, email=user_email)

@app.patch("/api/v1/users", response_model=MessageResponse)
def update_user(
    payload: UpdateUserRequest,
    user_email: str = Depends(require_user_email),
    db: Session = Depends(get_db)
):
    # Only the logged-in user (from token) can update their own record
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Apply partial updates if provided
    changed = False
    if payload.name is not None:
        user.name = payload.name
        changed = True
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
        changed = True

    if not changed:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No changes provided")

    db.add(user)
    db.commit()
    return MessageResponse(message="updated")

@app.delete("/api/v1/users", response_model=MessageResponse)
def delete_user(user_email: str = Depends(require_user_email), db: Session = Depends(get_db)):
    # Authenticated user deletes their own account
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    db.delete(user)
    db.commit()
    return MessageResponse(message="deleted")

# ----------------------------
# Notes endpoints (protected)
# Notes are stored encrypted at rest:
# - default: encrypted using APP_ENC_SECRET
# - custom_encryption=True: encrypted using a note-specific password from user
# ----------------------------
@app.post("/api/v1/notes", response_model=MessageResponse, status_code=status.HTTP_201_CREATED)
def create_note(payload: NoteCreateRequest, user_email: str = Depends(require_user_email), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Generate a random salt per note; stored alongside note so key derivation is repeatable
    salt = new_salt()

    # If user wants custom encryption, require a password and store hash for later verification
    if payload.custom_encryption:
        if not payload.password:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Password required for custom_encryption"
            )
        secret = payload.password
        note_pw_hash = hash_password(payload.password)
    else:
        # Otherwise use app secret (no note password stored)
        secret = APP_ENC_SECRET
        note_pw_hash = None

    # Encrypt note content before saving to DB
    encrypted = encrypt_note(payload.note, secret=secret, salt=salt)

    note = Note(
        user_id=user.id,
        title=payload.title,
        enc_note=encrypted,
        custom_encryption=payload.custom_encryption,
        note_password_hash=note_pw_hash,
        enc_salt=salt,
    )
    db.add(note)
    db.commit()
    return MessageResponse(message="created")

@app.get("/api/v1/notes", response_model=NoteListResponse)
def list_notes(user_email: str = Depends(require_user_email), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Return only minimal info (id/title), not decrypted content
    notes = db.query(Note).filter(Note.user_id == user.id).order_by(Note.id.asc()).all()
    return NoteListResponse(notes=[{"id": n.id, "title": n.title} for n in notes])

@app.post("/api/v1/notes/{note_id}", response_model=NoteDetailResponse)
def get_note(
    note_id: int,
    payload: NoteGetRequest,
    user_email: str = Depends(require_user_email),
    db: Session = Depends(get_db)
):
    # Ensure user exists and owns the note
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    note = db.query(Note).filter(Note.id == note_id, Note.user_id == user.id).first()
    if not note:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")

    # Determine which secret to use to decrypt
    if note.custom_encryption:
        # Must supply correct password to read custom-encrypted note
        if not payload.password:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Password required")
        if not note.note_password_hash or not verify_password(payload.password, note.note_password_hash):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Wrong password")
        secret = payload.password
    else:
        secret = APP_ENC_SECRET

    # Decrypt and return plaintext note
    plain = decrypt_note(note.enc_note, secret=secret, salt=note.enc_salt)
    return NoteDetailResponse(id=note.id, title=note.title, note=plain)

@app.patch("/api/v1/notes/{note_id}", response_model=MessageResponse)
def update_note(
    note_id: int,
    payload: NoteUpdateRequest,
    user_email: str = Depends(require_user_email),
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    note = db.query(Note).filter(Note.id == note_id, Note.user_id == user.id).first()
    if not note:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")

    changed = False

    # Update title if provided
    if payload.title is not None:
        note.title = payload.title
        changed = True

    # Update note body if provided (re-encrypt the new plaintext)
    if payload.note is not None:
        if note.custom_encryption:
            # Need correct note password to edit custom-encrypted notes
            if not payload.password:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Password required to edit encrypted note"
                )
            if not note.note_password_hash or not verify_password(payload.password, note.note_password_hash):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Wrong password")
            secret = payload.password
        else:
            secret = APP_ENC_SECRET

        # Reuse existing salt so decryption remains consistent
        note.enc_note = encrypt_note(payload.note, secret=secret, salt=note.enc_salt)
        changed = True

    if not changed:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No changes provided")

    db.add(note)
    db.commit()
    return MessageResponse(message="updated")

@app.delete("/api/v1/notes/{note_id}", response_model=MessageResponse)
def delete_note(note_id: int, user_email: str = Depends(require_user_email), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    note = db.query(Note).filter(Note.id == note_id, Note.user_id == user.id).first()
    if not note:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")

    db.delete(note)
    db.commit()
    return MessageResponse(message="deleted")
