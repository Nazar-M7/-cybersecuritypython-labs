"""Головний модуль FastAPI-застосунку."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import DESCRIPTION, TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ініціалізація бази під час запуску."""
    initialize_database()
    yield


app = FastAPI(title=TITLE, description=DESCRIPTION, lifespan=lifespan)


@app.get("/ping", tags=["system"], summary="Перевірка доступності")
def ping() -> dict[str, str]:
    """Перевірка стану API."""
    return {"status": "ok"}


@app.get("/student", tags=["system"], summary="Дані студента")
def get_student() -> dict[str, str | int]:
    """Інформація про автора та варіант."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }


app.include_router(categories.router)
app.include_router(records.router)
