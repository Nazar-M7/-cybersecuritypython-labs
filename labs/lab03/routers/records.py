"""Маршрути API для записів вимірювань."""

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import (
    RecordCreate,
    RecordRead,
    RecordReplace,
    RecordStatus,
)

router = APIRouter(prefix="/records", tags=["records"])


@router.get("", response_model=list[RecordRead], summary="Список записів")
def get_records(
    category_id: Annotated[int | None, Query(gt=0)] = None,
    record_status: Annotated[RecordStatus | None, Query(alias="status")] = None,
    min_value: Annotated[float | None, Query(ge=0, le=100)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[RecordRead]:
    """Отримати список записів із фільтрами та пагінацією."""
    return repository.list_records(
        category_id=category_id,
        status=record_status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне створення записів",
)
def create_records_bulk(
    payload: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
) -> list[RecordRead]:
    """Пакетно створити записи в межах однієї транзакції."""
    try:
        items = [item.model_dump() for item in payload]
        return repository.create_records_bulk(items)
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Категорію не знайдено",
        ) from exc
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Дублікат унікального коду запису",
        ) from exc


@router.get("/{record_id}", response_model=RecordRead, summary="Отримати один запис")
def get_record(
    record_id: Annotated[int, Path(gt=0)],
) -> RecordRead:
    """Отримати запис за id."""
    record = repository.get_record(record_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Запис не знайдено"
        )
    return record


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
)
def create_record(payload: RecordCreate) -> RecordRead:
    """Створити новий запис."""
    try:
        record = repository.create_record(payload.model_dump())
        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Категорію не знайдено",
            )
        return record
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Запис із таким кодом уже існує",
        ) from exc


@router.put("/{record_id}", response_model=RecordRead, summary="Оновити запис (PUT)")
def replace_record(
    record_id: Annotated[int, Path(gt=0)],
    payload: RecordReplace,
) -> RecordRead:
    """Повністю замінити запис."""
    try:
        found, record = repository.update_record(record_id, payload.model_dump())
        if not found:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Запис не знайдено",
            )
        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Категорію не знайдено",
            )
        return record
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Запис із таким кодом уже існує",
        ) from exc


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
)
def delete_record(
    record_id: Annotated[int, Path(gt=0)],
) -> Response:
    """Видалити запис."""
    if not repository.delete_record(record_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Запис не знайдено"
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
