"""Шар доступу до даних (SQL-запити без ORM)."""

from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection

_FIELDS = ("id", "code", "title", "category_id", "category_name", "value", "status")


def _to_record(row: tuple) -> dict[str, Any]:
    return dict(zip(_FIELDS, row, strict=True))


def list_categories() -> list[dict[str, Any]]:
    """Отримати всі категорії за зростанням id."""
    with closing(get_connection()) as conn:
        rows = conn.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [{"id": r[0], "name": r[1]} for r in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створити нову категорію."""
    with closing(get_connection()) as conn, conn:
        cur = conn.execute("INSERT INTO categories (name) VALUES (?)", (name,))
        return {"id": cur.lastrowid, "name": name}


def delete_category(category_id: int) -> bool:
    """Видалити категорію. Повертає False, якщо категорію не знайдено."""
    with closing(get_connection()) as conn, conn:
        cur = conn.execute("DELETE FROM categories WHERE id = ?", (category_id,))
        return cur.rowcount > 0


def get_record(record_id: int) -> dict[str, Any] | None:
    """Отримати один запис за id."""
    with closing(get_connection()) as conn:
        row = conn.execute(
            """
            SELECT r.id, r.code, r.title, r.category_id, c.name, r.value, r.status
            FROM records r JOIN categories c ON r.category_id = c.id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()
        return _to_record(row) if row else None


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Отримати список записів із фільтрами, сортуванням та пагінацією."""
    sql = """
        SELECT r.id, r.code, r.title, r.category_id, c.name, r.value, r.status
        FROM records r JOIN categories c ON r.category_id = c.id
    """
    conditions = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_to_record(r) for r in rows]


def create_record(data: dict[str, Any]) -> dict[str, Any] | None:
    """Створити запис. Повертає None, якщо вказана категорія не існує."""
    with closing(get_connection()) as conn, conn:
        cat = conn.execute(
            "SELECT name FROM categories WHERE id = ?", (data["category_id"],)
        ).fetchone()
        if not cat:
            return None
        cur = conn.execute(
            """
            INSERT INTO records (code, title, category_id, value, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
            ),
        )
        return {
            "id": cur.lastrowid,
            "code": data["code"],
            "title": data["title"],
            "category_id": data["category_id"],
            "category_name": cat[0],
            "value": data["value"],
            "status": data["status"],
        }


def update_record(
    record_id: int, data: dict[str, Any]
) -> tuple[bool, dict[str, Any] | None]:
    """Оновити запис. Повертає (чи_знайдено_запис, результат)."""
    with closing(get_connection()) as conn, conn:
        if not conn.execute(
            "SELECT id FROM records WHERE id = ?", (record_id,)
        ).fetchone():
            return False, None
        cat = conn.execute(
            "SELECT name FROM categories WHERE id = ?", (data["category_id"],)
        ).fetchone()
        if not cat:
            return True, None
        conn.execute(
            """
            UPDATE records
            SET code = ?, title = ?, category_id = ?, value = ?, status = ?
            WHERE id = ?
            """,
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
                record_id,
            ),
        )
        return True, {
            "id": record_id,
            "code": data["code"],
            "title": data["title"],
            "category_id": data["category_id"],
            "category_name": cat[0],
            "value": data["value"],
            "status": data["status"],
        }


def delete_record(record_id: int) -> bool:
    """Видалити запис. Повертає False, якщо запис не знайдено."""
    with closing(get_connection()) as conn, conn:
        cur = conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
        return cur.rowcount > 0


def create_records_bulk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Пакетне створення записів в одній транзакції."""
    with closing(get_connection()) as conn, conn:
        created = []
        for item in items:
            cat = conn.execute(
                "SELECT name FROM categories WHERE id = ?", (item["category_id"],)
            ).fetchone()
            if not cat:
                raise LookupError("Категорію не знайдено")
            cur = conn.execute(
                """
                INSERT INTO records (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    item["code"],
                    item["title"],
                    item["category_id"],
                    item["value"],
                    item["status"],
                ),
            )
            created.append(
                {
                    "id": cur.lastrowid,
                    "code": item["code"],
                    "title": item["title"],
                    "category_id": item["category_id"],
                    "category_name": cat[0],
                    "value": item["value"],
                    "status": item["status"],
                }
            )
        return created
