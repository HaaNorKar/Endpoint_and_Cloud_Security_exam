from pydantic import BaseModel, EmailStr, Field
from typing import Optional

# ----------------------------
# Auth / User-related schemas
# ----------------------------

class RegisterRequest(BaseModel):
    # Human-readable name (required). Field(..., ...) means "required".
    name: str = Field(..., min_length=1, max_length=200)

    # EmailStr validates the input looks like a real email address.
    email: EmailStr

    # Password constraints for basic hygiene (length).
    # Note: bcrypt has a 72-byte limit for passwords *after encoding*.
    # If you ever see bcrypt errors, keep max_length <= 72 or truncate before hashing.
    password: str = Field(..., min_length=6, max_length=200)

    # Optional username (some apps allow login by username, but here email is used).
    username: Optional[str] = Field(default=None, max_length=64)


class RegisterResponse(BaseModel):
    # Simple response message for UI/logging.
    message: str

    # Newly created user's DB id.
    user_id: int


class LoginRequest(BaseModel):
    # Email + password login payload.
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    # JWT (or similar) token that clients store and send in Authorization header.
    access_token: str

    # Token type is typically "bearer" for Authorization: Bearer <token>
    token_type: str = "bearer"


class CheckLoginResponse(BaseModel):
    # Used by protected endpoint to confirm auth works.
    authenticated: bool
    email: EmailStr


class UpdateUserRequest(BaseModel):
    # Partial update schema: any field can be omitted (None).
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)

    # Allow password update. Same note as above about bcrypt length.
    password: Optional[str] = Field(default=None, min_length=6, max_length=200)


class MessageResponse(BaseModel):
    # Generic response wrapper for endpoints that return just a message.
    message: str


# ----------------------------
# Notes-related schemas
# ----------------------------

class NoteCreateRequest(BaseModel):
    # Note title (required)
    title: str = Field(..., min_length=1, max_length=200)

    # Note content (required). Stored encrypted in DB.
    note: str = Field(..., min_length=1)

    # If True: encrypt with a user-provided password (per-note password).
    # If False: encrypt with app-wide secret.
    custom_encryption: bool = False

    # Optional password used when custom_encryption=True.
    # You can validate at runtime that password is provided if custom_encryption=True.
    password: Optional[str] = Field(default=None, min_length=1, max_length=200)


class NoteListItem(BaseModel):
    # Minimal item for list endpoints.
    id: int
    title: str


class NoteListResponse(BaseModel):
    # List wrapper for consistent API shape.
    notes: list[NoteListItem]


class NoteGetRequest(BaseModel):
    # For decrypting custom-encrypted notes, the caller can supply the password.
    password: Optional[str] = Field(default=None, min_length=1, max_length=200)


class NoteDetailResponse(BaseModel):
    # Full note view returned after decryption.
    id: int
    title: str
    note: str


class NoteUpdateRequest(BaseModel):
    # Partial update: any of these can be omitted.
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    note: Optional[str] = Field(default=None, min_length=1)

    # If the note is custom-encrypted, updates may require the password to decrypt/re-encrypt.
    password: Optional[str] = Field(default=None, min_length=1, max_length=200)
