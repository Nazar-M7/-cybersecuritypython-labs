# Lab 04 — Варіант 11: Інтеграція із зовнішніми Web API (NVD CVE API 2.0) та автоматизоване тестування

## Правило варіанта 11
- **Номер варіанта:** `11` (`shared/student.py`: Малишко Назарій Ігорович, КБ-209)
- **Напрям відбору для ручного огляду:** Потрібна взаємодія користувача
- **Поріг (`threshold`, `T`):** `6.0`
- **Поле CVSS v3.1 (`field`):** `userInteraction`
- **Очікуване значення (`expected`):** `REQUIRED`
- **Умова стану `review`:** `score >= 6.0` і `cvssData["userInteraction"] == "REQUIRED"` у тій самій вибраній оцінці CVSS v3.1.

## Встановлення залежностей
Виконуйте команди з кореня репозиторію в активованому віртуальному середовищі:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Запуск у локальному режимі (без мережі)
```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

## Запуск із запитом до NVD API
```bash
python -m labs.lab04.main --cve CVE-2021-44228
```
За потреби передавання ключа NVD API задайте змінну середовища `NVD_API_KEY` (ключ передається в HTTP-заголовку `apiKey`):
```bash
NVD_API_KEY="your_api_key_here" python -m labs.lab04.main --cve CVE-2021-44228
```

## Формат JSON-звіту
Програма виводить у `stdout` один JSON-об'єкт з такими ключами:
- `cve_id` — запитаний ідентифікатор CVE;
- `variant` — номер варіанта (`11`);
- `description` — англійський опис вразливості або `null`;
- `vuln_status` — статус запису NVD або `null`;
- `cvss_version` — `"3.1"` або `null`;
- `score` — базова оцінка CVSS v3.1 або `null`;
- `score_source` — джерело вибраної оцінки або `null`;
- `vector` — рядок вектора CVSS v3.1 або `null`;
- `rule` — `{"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"}`;
- `observed` — фактичне значення `userInteraction` у вибраній оцінці або `null`;
- `decision` — один зі станів: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Запуск автоматизованих тестів та перевірка стилю коду
```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
