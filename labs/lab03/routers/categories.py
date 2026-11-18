"""Маршрути API для категорій."""

import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["categories"])


@router.get("", response_model=list[CategoryRead], summary="Список категорій")
def get_categories() -> list[CategoryRead]:
    """Отримати всі категорії за зростанням id."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створення категорії",
)
def create_category(payload: CategoryCreate) -> CategoryRead:
    """Створити нову категорію."""
    try:
        return repository.create_category(payload.name)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Категорія з такою назвою вже існує",
        ) from exc


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалення категорії",
)
def delete_category(
    category_id: Annotated[int, Path(gt=0, description="ID категорії")],
) -> Response:
    """Видалити порожню категорію."""
    try:
        if not repository.delete_category(category_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Категорію не знайдено",
            )
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Неможливо видалити категорію, яка містить записи",
        ) from exc
