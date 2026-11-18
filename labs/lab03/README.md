# Lab 03 — Варіант 11: Облік завантаження каналів зв’язку

## Предметна область
Сервіс обліку вимірювань завантаження каналів зв’язку:
- **Категорії (`categories`)** визначають канал зв’язку: `internet` (`id=1`), `vpn` (`id=2`), `backup_link` (`id=3`).
- **Записи (`records`)** містять вимірювання завантаження каналу:
  - `code` — унікальний код запису (довжина після обрізання пробілів: `3..40`, початковий формат `V11-01` .. `V11-08`);
  - `title` — назва запису (довжина після обрізання пробілів: `3..120`, початкові записи: `Вимірювання каналу 01` .. `Вимірювання каналу 08`);
  - `category_id` — посилання на категорію каналу (`FOREIGN KEY ... ON DELETE RESTRICT`);
  - `value` — частка використання пропускної здатності каналу у відсотках (`float`, скінченне значення у діапазоні `0.0..100.0` включно);
  - **Одиниця вимірювання (`unit`)**: `percent`;
  - **Поріг (`threshold`)**: `70.0`;
  - `status` — стан перевірки вимірювання (`new`, `in_progress`, `done`).

## Встановлення залежностей
Виконуйте команди з кореня репозиторію в активованому віртуальному середовищі:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Ініціалізація бази та початкове заповнення
```bash
python -m labs.lab03.database
python -m labs.lab03.seed
```
Повторний запуск `python -m labs.lab03.seed` для непорожньої бази не змінює наявні дані й не створює дублікатів.

## Запуск Web API
```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```
Після запуску інтерактивна документація доступна за адресами:
- Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI JSON: `http://127.0.0.1:8000/openapi.json`

## Перевірка стилю коду (Ruff)
```bash
ruff check labs/lab03
ruff format --check labs/lab03
ruff check .
ruff format --check .
```

## Приклади основних запитів

### 1. Системні маршрути та категорії
```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/categories"
```

### 2. Створення та видалення порожньої категорії
```bash
curl -i -X POST "http://127.0.0.1:8000/categories" \
  -H "Content-Type: application/json" \
  -d '{"name":"satellite"}'

curl -i -X DELETE "http://127.0.0.1:8000/categories/4"
```

### 3. Повний цикл CRUD для запису
```bash
# Створення запису (201 Created)
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V11-TEST","title":"Навчальне вимірювання каналу","category_id":1,"value":74.5,"status":"new"}'

# Читання створеного запису (200 OK)
curl -i "http://127.0.0.1:8000/records/9"

# Повна заміна змінюваних полів запису (200 OK)
curl -i -X PUT "http://127.0.0.1:8000/records/9" \
  -H "Content-Type: application/json" \
  -d '{"code":"V11-TEST","title":"Оновлене вимірювання каналу","category_id":2,"value":65.0,"status":"done"}'

# Видалення запису (204 No Content)
curl -i -X DELETE "http://127.0.0.1:8000/records/9"
```

### 4. Фільтрація та пагінація
```bash
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&min_value=70&limit=5&offset=0"
curl -i "http://127.0.0.1:8000/records?q=04"
```

### 5. Пакетне створення записів та перевірка атомарності транзакції
```bash
# Успішне пакетне додавання (201 Created)
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V11-09","title":"Вимірювання каналу 09","category_id":1,"value":55.0,"status":"new"},{"code":"V11-10","title":"Вимірювання каналу 10","category_id":3,"value":42.0,"status":"in_progress"}]'

# Спроба пакетного додавання з дублікатом коду (409 Conflict, транзакція скасовується повністю)
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V11-ROLLBACK","title":"Перший елемент","category_id":1,"value":40.0,"status":"new"},{"code":"V11-01","title":"Дублікат коду","category_id":2,"value":50.0,"status":"new"}]'
```

