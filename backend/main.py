"""
CONSTRUCT AI — Backend REST API v1.3 (FastAPI + Gemini API + Hardened Web Parser + SQLite)
Run: uvicorn main:app --host 127.0.0.1 --port 8000 --reload
"""
import csv
import io
import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import parser_service
import seed_norms

load_dotenv(dotenv_path=Path(__file__).with_name(".env"))
parser_service.init_db()
seed_norms.seed_kz_norms()

app = FastAPI(
    title="CONSTRUCT AI API",
    description="Architecture, Engineering, Kazakhstan Norms, Gemini Vision & Safe Web Parsing API.",
    version="1.3.0",
)

# Strict CORS allowlist (never wildcard '*')
default_origins = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000"
origins = [o.strip() for o in os.getenv("CORS_ORIGINS", default_origins).split(",") if o.strip() and o.strip() != "*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.6-flash").strip()
GEMINI_FALLBACK_MODEL = os.getenv("GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite").strip()
GEMINI_TIMEOUT_SECONDS = int(os.getenv("GEMINI_TIMEOUT_SECONDS", "30"))

try:
    from google import genai
    from google.genai import types as genai_types
    gemini_client = genai.Client(api_key=GEMINI_API_KEY) if GEMINI_API_KEY else None
except Exception:
    genai_types = None
    gemini_client = None

ALLOWED_DRAWING_TYPES = {"image/png", "image/jpeg", "image/webp", "application/pdf"}


def _is_valid_image_or_pdf(data: bytes, content_type: str) -> bool:
    if content_type == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if content_type == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if content_type == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if content_type == "application/pdf":
        return data.startswith(b"%PDF-")
    return False


class ChatRequest(BaseModel):
    message: str
    context: Optional[str] = None
    include_parsed_context: bool = True


class ScrapeRequest(BaseModel):
    url: str
    category: str = "norms"


class ProjectCheckRequest(BaseModel):
    building_type: str
    floors: int
    total_area: float
    floor_height: float = 3.0
    evacuation_exits: int = 2
    seismic_region: str = "almaty"
    mgn_accessible: bool = True
    fire_alarm: bool = True


@app.get("/api/health")
def health():
    records = parser_service.list_records(limit=500)
    key_configured = bool(GEMINI_API_KEY)
    gemini_status = "configured_unverified" if (key_configured and gemini_client is not None) else "unconfigured"
    return {
        "status": "ok",
        "version": "1.3.0",
        "gemini_key_configured": key_configured,
        "gemini_sdk_loaded": gemini_client is not None,
        "gemini_status": gemini_status,
        "database": "sqlite (construct_ai.db)",
        "records_count": len(records),
        "cors_origins": origins,
    }


@app.post("/api/parser/scrape")
def scrape_endpoint(req: ScrapeRequest):
    if req.category not in ("norms", "materials", "news"):
        raise HTTPException(status_code=400, detail="Допустимые категории: norms, materials, news.")
    try:
        items = parser_service.scrape_url(req.url, req.category)
        return {"status": "ok", "category": req.category, "count": len(items), "items": items}
    except parser_service.UnsafeURLError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except parser_service.RobotsDisallowedError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Ошибка загрузки источника: {exc}")


@app.post("/api/parser/pdf")
async def parse_pdf_endpoint(file: UploadFile = File(...), keyword: Optional[str] = Form(None)):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Поддерживаются только PDF-файлы.")
    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Размер PDF превышает лимит 25 МБ.")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(status_code=400, detail="Содержимое файла не соответствует формату PDF.")
    try:
        result = parser_service.parse_pdf_bytes(data, file.filename, keyword=keyword)
        return {"status": "ok", **result}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Ошибка извлечения PDF: {exc}")


@app.post("/api/analyze-drawing")
async def analyze_drawing_endpoint(file: UploadFile = File(...)):
    ct = (file.content_type or "").lower()
    if ct not in ALLOWED_DRAWING_TYPES:
        raise HTTPException(status_code=400, detail="Поддерживаются только PNG, JPG, WebP и PDF файлы.")
    data = await file.read()
    if len(data) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Размер файла превышает лимит 15 МБ.")
    if not _is_valid_image_or_pdf(data, ct):
        raise HTTPException(status_code=400, detail="Сигнатура файла не соответствует заявленному типу.")

    if gemini_client is None or genai_types is None:
        return {
            "status": "not_connected",
            "mode": "not_connected",
            "filename": file.filename,
            "size_bytes": len(data),
            "message": "Не подключено: задайте GEMINI_API_KEY в .env и установите пакет google-genai для реального анализа чертежей через Gemini Vision.",
        }

    try:
        prompt = (
            "Ты — инженер-архитектор. Проанализируй загруженный чертёж или план этажа: "
            "перечисли различимые помещения и подписи, габариты/оси (если читаются), "
            "предварительные замечания и рекомендации. Не выдумывай нечитаемые размеры."
        )
        part = genai_types.Part.from_bytes(data=data, mime_type=ct)
        res = gemini_client.models.generate_content(model=GEMINI_MODEL, contents=[prompt, part])
        return {
            "status": "ok",
            "mode": "live",
            "filename": file.filename,
            "analysis_text": res.text,
        }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Ошибка обращения к Gemini Vision API: {exc}")


@app.get("/api/parser/records")
def get_parsed_records(category: Optional[str] = Query(None), limit: int = Query(150, ge=1, le=500)):
    items = parser_service.list_records(category=category, limit=limit)
    return {"count": len(items), "items": items}


@app.get("/api/parser/export")
def export_parsed_records(format: str = Query("json"), category: Optional[str] = Query(None)):
    items = parser_service.list_records(category=category, limit=500)
    if format == "csv":
        output = io.StringIO()
        fieldnames = ["id", "category", "code", "title", "doc_date", "source_url", "summary", "created_at"]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(items)
        output.seek(0)
        return StreamingResponse(
            iter(["\ufeff" + output.getvalue()]),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=construct_ai_parsed.csv"},
        )
    return {"source": "sqlite", "category": category or "all", "count": len(items), "items": items}


@app.post("/api/chat")
def chat(req: ChatRequest):
    chunks = parser_service.retrieve_rag_chunks(req.message, limit=8) if req.include_parsed_context else []
    citations = []
    seen_cite = set()
    rag_blocks = []

    for idx, ch in enumerate(chunks, start=1):
        cite_key = (ch.get("doc_title"), ch.get("page_number"), ch.get("section_ref"), ch.get("source_url"))
        if cite_key not in seen_cite:
            seen_cite.add(cite_key)
            citations.append({
                "title": ch.get("doc_title"),
                "code": ch.get("doc_code"),
                "date": ch.get("doc_date"),
                "status": ch.get("doc_status") or "Статус не подтверждён",
                "page": ch.get("page_number"),
                "section": ch.get("section_ref"),
                "url": ch.get("source_url"),
                "score": ch.get("score"),
            })
        rag_blocks.append(
            f"[Источник {idx}] Документ: {ch.get('doc_title')} | Шифр: {ch.get('doc_code') or '—'} | "
            f"Дата редакции: {ch.get('doc_date') or 'не указана'} | Статус: {ch.get('doc_status') or 'не подтверждён'} | "
            f"Стр.: {ch.get('page_number') or '—'} | Пункт: {ch.get('section_ref') or '—'} | URL: {ch.get('source_url')}\n"
            f"{ch.get('chunk_text')}"
        )

    if req.include_parsed_context and not chunks:
        return {
            "status": "no_context",
            "mode": "rag_empty",
            "reply": (
                "В базе SQLite не найдено подтверждённых фрагментов по вашему запросу. "
                "Я не могу придумывать нормативные требования, номера пунктов или страниц. "
                "Загрузите нужный PDF-документ в Data Parser или уточните формулировку запроса."
            ),
            "citations": [],
            "chunks_used": 0,
        }

    if gemini_client is None:
        return {
            "status": "not_connected",
            "mode": "not_connected",
            "reply": (
                "Gemini API не подключён: переменная GEMINI_API_KEY не задана в backend/.env "
                "или не установлен пакет google-genai. Найдено релевантных фрагментов в SQLite: "
                f"{len(chunks)}."
            ),
            "citations": citations,
            "chunks_used": len(chunks),
        }

    system_prompt = (
        "Ты — CONSTRUCT AI, строгий нормативно-технический ассистент по архитектуре и строительству в Казахстане.\n"
        "ПРАВИЛА:\n"
        "1. Отвечай ИСКЛЮЧИТЕЛЬНО на основании переданных фрагментов из базы SQLite.\n"
        "2. НЕ придумывай номера пунктов, страниц, требования, даты или ссылки.\n"
        "3. Для каждого утверждения обязательно указывай: название документа, шифр, номер пункта (если есть в фрагменте), "
        "страницу (если есть), дату редакции/статус (не называй документ действующим без подтверждения в поле Статус) и ссылку на источник.\n"
        "4. Если в переданных фрагментах нет ответа на вопрос — прямо напиши, что подтверждённых данных в базе нет."
    )
    rag_context = "\n\n".join(rag_blocks)
    full_prompt = (
        f"{system_prompt}\n\n"
        f"=== НАЙДЕННЫЕ ФРАГМЕНТЫ (RAG из SQLite) ===\n{rag_context}\n\n"
        f"Дополнительный контекст пользователя:\n{req.context or '—'}\n\n"
        f"Вопрос пользователя: {req.message}"
    )

    try:
        from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

        models_to_try = [GEMINI_MODEL]
        if GEMINI_FALLBACK_MODEL and GEMINI_FALLBACK_MODEL != GEMINI_MODEL:
            models_to_try.append(GEMINI_FALLBACK_MODEL)

        last_exc = None
        last_timeout = False

        for attempt_idx, model_name in enumerate(models_to_try):
            def _call_gemini(m=model_name):
                return gemini_client.models.generate_content(
                    model=m,
                    contents=full_prompt,
                )

            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(_call_gemini)
                    res = future.result(timeout=GEMINI_TIMEOUT_SECONDS)

                return {
                    "status": "ok",
                    "mode": "gemini_live",
                    "model": model_name,
                    "reply": res.text,
                    "citations": citations,
                    "chunks_used": len(chunks),
                    "fallback_used": attempt_idx > 0,
                }
            except FuturesTimeoutError:
                last_timeout = True
                last_exc = None
                continue
            except Exception as exc:
                last_exc = exc
                low = str(exc).lower()
                if "503" in low or "unavailable" in low or "high demand" in low or "overloaded" in low:
                    continue
                raise

        if last_timeout and last_exc is None:
            return {
                "status": "timeout",
                "mode": "error_fallback",
                "reply": f"Превышено время ожидания ответа от Gemini API ({GEMINI_TIMEOUT_SECONDS} сек). Повторите запрос позже.",
                "citations": citations,
                "chunks_used": len(chunks),
            }
        raise last_exc
    except Exception as exc:
        msg = str(exc)
        low = msg.lower()
        if "429" in low or "quota" in low or "rate" in low:
            err_status = "rate_limited"
            err_reply = "Превышен лимит запросов к Gemini API (HTTP 429). Подождите и повторите попытку."
        else:
            err_status = "api_error"
            err_reply = f"Ошибка обращения к Gemini API: {msg}"
        return {
            "status": err_status,
            "mode": "error_fallback",
            "reply": err_reply,
            "citations": citations,
            "chunks_used": len(chunks),
        }


@app.post("/api/project-check")
def project_check(req: ProjectCheckRequest):
    total_h = req.floors * req.floor_height
    findings = []
    score = 100
    if req.building_type == "public" and total_h > 50:
        score -= 15
        findings.append({"status": "warn", "code": "СН РК 3.02-07-2014", "message": "Высота > 50 м — требуются СТУ."})
    if req.seismic_region in ("almaty", "shymkent"):
        findings.append({"status": "warn", "code": "СП РК 2.03-30-2017", "message": "Необходим расчёт на сейсмические нагрузки."})
    if (req.floors > 2 or req.total_area > 600) and req.evacuation_exits < 2:
        score -= 25
        findings.append({"status": "error", "code": "СН РК 2.02-01-2023", "message": "Проверьте количество эвакуационных выходов."})
    if not req.mgn_accessible:
        score -= 20
        findings.append({"status": "error", "code": "СН РК 3.06-01-2011", "message": "Не учтена доступность для МГН."})
    return {
        "disclaimer": "Предварительная проверка не заменяет официальную экспертизу.",
        "estimated_height_m": round(total_h, 2),
        "score": max(score, 0),
        "findings": findings,
    }
