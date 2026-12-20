# CONSTRUCT AI — Architecture meets Intelligence (v1.3)

Самодостаточная платформа для архитектуры, строительства, инженерных расчётов, нормативов Казахстана (СН РК, СП РК, ГОСТ), безопасного веб-парсинга и интеграции с Gemini API.

## Быстрый запуск на Windows

1. Распакуйте архив `construct_ai_project.zip`.
2. Установите Python 3.11+ (отметьте **Add Python to PATH** при установке).
3. Дважды нажмите **`start_windows.bat`** — скрипт создаст `.env`, установит зависимости в `backend\.venv`, запустит FastAPI (`http://127.0.0.1:8000`) и раздаст фронтенд (`http://127.0.0.1:5173/public_demo.html`).

Или вручную в PowerShell:
```powershell
copy .env.example .env
# При необходимости укажите GEMINI_API_KEY в .env

cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```
Во втором окне PowerShell:
```powershell
cd frontend
python -m http.server 5173 --bind 127.0.0.1
```

## Запуск автоматических тестов (без интернета)

```bash
python3 -m unittest discover -s backend/tests -p "test_*.py" -v
```

## API-маршруты Backend (`backend/main.py`)

- `GET /api/health` — статус сервера, SQLite, список CORS и раздельная индикация `gemini_key_configured` / `gemini_status`.
- `POST /api/parser/scrape` — безопасный парсинг URL (`norms`, `materials`, `news`) с проверкой SSRF, каждого редиректа, DNS rebinding и fail-closed `robots.txt`.
- `POST /api/parser/pdf` — извлечение текста, таблиц и шифров нормативов РК (`pdfplumber` / `PyMuPDF`).
- `POST /api/analyze-drawing` — безопасная проверка изображений/PDF по сигнатурам файлов и передача в Gemini Vision (возвращает `status: "not_connected"`, если `GEMINI_API_KEY` не задан).
- `GET /api/parser/records` — загрузка сохранённых записей из SQLite.
- `GET /api/parser/export` — экспорт данных из SQLite в `json` или `csv`.
- `POST /api/chat` — AI Assistant с релевантным контекстом из SQLite и ссылками на источники.
- `POST /api/project-check` — предварительная проверка параметров здания.
