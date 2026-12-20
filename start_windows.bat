@echo off
chcp 65001 >nul
echo === CONSTRUCT AI v1.3 — Запуск (Windows) ===
echo.
if not exist ".env" (
  copy .env.example .env >nul
  echo [INFO] Создан файл .env из шаблона. При необходимости укажите GEMINI_API_KEY.
)
echo [1/2] Запуск FastAPI Backend на http://127.0.0.1:8000 ...
start "CONSTRUCT AI Backend" cmd /k "cd backend && if not exist .venv (python -m venv .venv) && call .venv\Scripts\activate && pip install -r requirements.txt && uvicorn main:app --host 127.0.0.1 --port 8000 --reload"
echo [2/2] Запуск Frontend на http://127.0.0.1:5173/public_demo.html ...
start "CONSTRUCT AI Frontend" cmd /k "cd frontend && python -m http.server 5173 --bind 127.0.0.1"
echo.
echo Откройте в браузере: http://127.0.0.1:5173/public_demo.html
echo Swagger API Docs:    http://127.0.0.1:8000/docs
pause
