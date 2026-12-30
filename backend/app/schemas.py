from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class SmsRequest(BaseModel):
    message: str = Field(min_length=1, max_length=10000)


class IncomingSmsRequest(BaseModel):
    external_message_id: str = Field(min_length=1, max_length=500)
    sender: str = Field(default="", max_length=320)
    message: str = Field(min_length=1, max_length=10000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=10000)


class EmailRequest(BaseModel):
    sender: EmailStr
    sender_name: str | None = Field(default=None, max_length=200)
    subject: str = Field(default="", max_length=500)
    body: str = Field(min_length=1, max_length=100000)
    attachment_metadata: str | None = Field(default=None, max_length=500)


class SettingsRequest(BaseModel):
    history_enabled: bool
    content_retention_enabled: bool
    risk_sensitivity: str = Field(pattern="^(conservative|balanced|aggressive)$")
    classification_threshold: float = Field(default=0.5, ge=0.1, le=0.9)
    theme: str = Field(pattern="^(dark|light)$")
