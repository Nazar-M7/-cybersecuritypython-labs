"""Початкове заповнення бази з JSON."""

import json
import sqlite3
from contextlib import closing

from labs.lab03.database import BASE_DIR, get_connection, initialize_database

SEED_FILE = BASE_DIR / "data" / "seed.json"


def seed_database() -> None:
    """Заповнити порожню базу початковими категоріями та записами."""
    initialize_database()

    with closing(get_connection()) as conn:
        count = conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        if count > 0:
            print("База даних вже містить дані. Заповнення пропущено.")
            return

        data = json.loads(SEED_FILE.read_text(encoding="utf-8"))
        categories = [(c["id"], c["name"]) for c in data["categories"]]
        records = [
            (r["code"], r["title"], r["category_id"], r["value"], r["status"])
            for r in data["records"]
        ]

        with conn:
            conn.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)", categories
            )
            conn.executemany(
                """
                INSERT INTO records (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                records,
            )
    print("Початкові дані успішно додано.")


if __name__ == "__main__":
    try:
        seed_database()
    except (json.JSONDecodeError, KeyError, sqlite3.IntegrityError) as e:
        print(f"Помилка початкового заповнення: {e}")
