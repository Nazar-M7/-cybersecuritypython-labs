"""Командний інтерфейс (CLI) для перегляду та аналізу записів CVE із NVD."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: str | Path) -> dict[str, Any]:
    """Прочитати локальний UTF-8 JSON-файл із відповіддю NVD."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if type(data) is not dict:
        raise ValueError("JSON root must be an object.")
    return data


def _build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        description="NVD CVE v3.1 analyzer CLI utility",
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="CVE identifier matching CVE-YYYY-NNNN+",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional path to local NVD JSON response file",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI: повертає код завершення 0, 1 або 2."""
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not (1 <= VARIANT_NUMBER <= 15)
    ):
        print(
            "Помилка: номер варіанта має бути цілим числом від 1 до 15.",
            file=sys.stderr,
        )
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)

    cve_id: str = args.cve
    if not CVE_PATTERN.fullmatch(cve_id):
        print(
            "Помилка: неправильний формат ідентифікатора --cve "
            "(очікується CVE-YYYY-NNNN+).",
            file=sys.stderr,
        )
        return 2

    if args.input is not None:
        try:
            payload = load_response(args.input)
        except OSError:
            print(
                f"Помилка читання вхідного файла: {args.input}",
                file=sys.stderr,
            )
            return 1
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            print(
                "Помилка: вхідний файл не містить коректного JSON-об'єкта.",
                file=sys.stderr,
            )
            return 1
    else:
        try:
            payload = api_client.fetch_response(cve_id)
        except requests.exceptions.Timeout:
            print(
                "Помилка мережі: перевищено час очікування відповіді від NVD API.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.ConnectionError:
            print(
                "Помилка мережі: не вдалося встановити з'єднання з NVD API.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.HTTPError as exc:
            status_code = (
                exc.response.status_code if exc.response is not None else "unknown"
            )
            print(
                f"Помилка HTTP під час звернення до NVD API (статус {status_code}).",
                file=sys.stderr,
            )
            return 1
        except (
            requests.exceptions.JSONDecodeError,
            json.JSONDecodeError,
            ValueError,
        ):
            print(
                "Помилка: відповідь NVD API не є коректним JSON-об'єктом.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.RequestException:
            print(
                "Помилка виконання HTTP-запиту до NVD API.",
                file=sys.stderr,
            )
            return 1

    try:
        record = analysis.extract_record(payload, cve_id)
        report = analysis.build_report(record, cve_id, VARIANT_NUMBER)
    except ValueError as exc:
        print(
            f"Помилка перевірки структури даних NVD: {exc}",
            file=sys.stderr,
        )
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
