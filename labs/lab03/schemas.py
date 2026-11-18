"""Pydantic-моделі для валідації вхідних і вихідних даних."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RecordStatus = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    """Створення нової категорії."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    name: str = Field(min_length=2, max_length=40)


class CategoryRead(CategoryCreate):
    """Читання категорії."""

    id: int = Field(gt=0)


class RecordCreate(BaseModel):
    """Створення вимірювання завантаження каналу."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: float = Field(ge=0, le=100, allow_inf_nan=False)
    status: RecordStatus


class RecordReplace(RecordCreate):
    """Повна заміна полів запису (PUT)."""


class RecordRead(RecordCreate):
    """Читання запису з назвою категорії."""

    id: int = Field(gt=0)
    category_name: str
