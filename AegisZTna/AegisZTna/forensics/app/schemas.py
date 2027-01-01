from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid4
from pydantic import BaseModel, Field, field_validator

class ForensicEvent(BaseModel):
    event_id: UUID = Field(default_factory=uuid4)
    source_type: Literal['linux-host', 'ztna-gateway']
    source_id: str = Field(min_length=1, max_length=120)
    event_type: str = Field(min_length=1, max_length=120)
    event_time: datetime
    user_id: str | None = Field(default=None, max_length=120)
    session_id: str | None = Field(default=None, max_length=120)
    resource_id: str | None = Field(default=None, max_length=120)
    simulated: bool = False
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator('event_time')
    @classmethod
    def require_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError('event_time must include timezone')
        return value.astimezone(timezone.utc)
