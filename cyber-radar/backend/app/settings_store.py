"""Settings an administrator can change while the system runs."""

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .engine.stats import Thresholds
from .models import AppSetting


class DetectionSettings(BaseModel):
    z: float = Field(default=4.0, ge=2, le=20)
    min_change: float = Field(default=0.2, ge=0, le=10)
    window: int = Field(default=72, ge=12, le=720)
    min_samples: int = Field(default=24, ge=7, le=720)
    shift_points: int = Field(default=6, ge=3, le=48)


def detection(db: Session) -> DetectionSettings:
    row = db.get(AppSetting, "detection")
    return DetectionSettings(**row.value) if row else DetectionSettings()


def save_detection(db: Session, value: DetectionSettings) -> None:
    db.merge(AppSetting(key="detection", value=value.model_dump()))


def thresholds(db: Session) -> Thresholds:
    return Thresholds(**detection(db).model_dump())
