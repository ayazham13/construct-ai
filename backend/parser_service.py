"""
CONSTRUCT AI — Hardened Web Parsing, PDF Extraction & SQLite Service (v1.3)
Security features:
- Strict SSRF protection with DNS resolution validation & IP verification
- Every HTTP redirect hop is manually followed & re-validated against SSRF rules (max 3 hops)
- Fail-closed robots.txt compliance (blocks if disallowed OR if robots.txt cannot be verified;
  allows only on explicit HTTP 404/410 indicating no robots.txt exists)
- BeautifulSoup4 HTML extraction for norms, materials, and news
- pdfplumber / PyMuPDF PDF text & table extraction with keyword search
- SQLite persistence with deduplication and relevance search for AI Assistant context
"""
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib import robotparser
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

DB_PATH = os.getenv("CONSTRUCT_DB_PATH", os.path.join(os.path.dirname(__file__), "construct_ai.db"))
USER_AGENT = "CONSTRUCT-AI-Parser/1.3 (+https://example.com; architecture research)"
HEADERS = {"User-Agent": USER_AGENT}
MAX_REDIRECTS = 3
NORM_REGEX = re.compile(r"(СН\s*РК|СП\s*РК|ГОСТ|СНиП\s*РК)\s*[\d.\-]+", re.IGNORECASE)
SECTION_REGEX = re.compile(r"(?m)^\s*(\d+(?:\.\d+){1,4})[\s.)]+\S")
DATE_REGEX = re.compile(r"\b\d{2}\.\d{2}\.\d{4}\b|\b\d{4}-\d{2}-\d{2}\b")
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "ip6-localhost",
    "ip6-loopback",
}


class UnsafeURLError(ValueError):
    """Raised when a URL fails SSRF / safety validation."""


class RobotsDisallowedError(PermissionError):
    """Raised when target robots.txt disallows scraping or cannot be safely verified."""


def _ensure_global_ip(ip_obj: ipaddress._BaseAddress, host: str) -> None:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise UnsafeURLError(
            f"Доступ к внутреннему или защищённому IP-адресу ({host} → {ip_obj}) запрещён."
        )


def resolve_and_validate_url(url: str) -> Tuple[str, List[str]]:
    """
    Validates scheme (http/https only), hostname blocklist, and resolves DNS,
    verifying EVERY returned IP address is globally routable (public).
    Returns (cleaned_url, validated_ip_list).
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise UnsafeURLError("URL не может быть пустым.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeURLError("Разрешены только URL со схемой http:// или https://.")
    if not parsed.hostname:
        raise UnsafeURLError("Некорректный URL: отсутствует доменное имя.")
    if parsed.username or parsed.password:
        raise UnsafeURLError("URL с встроенными учётными данными запрещены.")

    host = parsed.hostname.lower().rstrip(".")
    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise UnsafeURLError(f"Доступ к защищённому адресу '{host}' запрещён.")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _ensure_global_ip(ip_obj, host)
        return cleaned, [str(ip_obj)]

    # DNS resolution check (guards against DNS pointing to internal IPs)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Не удалось разрешить домен '{host}': {exc}") from exc

    if not infos:
        raise UnsafeURLError(f"Домен '{host}' не имеет IP-адресов.")

    validated_ips: List[str] = []
    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        _ensure_global_ip(ip_obj, host)
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    return cleaned, validated_ips


def validate_public_url(url: str) -> str:
    safe_url, _ = resolve_and_validate_url(url)
    return safe_url


def check_robots_allowed(url: str, timeout: int = 6) -> bool:
    """
    Fail-closed robots.txt checker.
    - Returns True ONLY if robots.txt returns HTTP 404/410 (no file) OR HTTP 200 permitting access.
    - Returns False if robots.txt disallows access OR cannot be verified (timeout, error, 5xx, 403).
    """
    parsed = urlparse(url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    try:
        validate_public_url(robots_url)
        resp = requests.get(robots_url, headers=HEADERS, timeout=timeout, allow_redirects=False)
    except (UnsafeURLError, requests.RequestException):
        return False

    if resp.status_code in (404, 410):
        return True
    if resp.status_code != 200:
        return False

    rp = robotparser.RobotFileParser()
    rp.parse(resp.text.splitlines())
    return rp.can_fetch(USER_AGENT, url) and rp.can_fetch("*", url)


def safe_get_with_redirects(url: str, timeout: int = 15) -> Tuple[requests.Response, str]:
    """
    Fetches URL manually following redirects up to MAX_REDIRECTS,
    re-validating SSRF rules and robots.txt on EVERY hop to prevent redirect SSRF / DNS rebinding.
    """
    current_url = url
    for _ in range(MAX_REDIRECTS + 1):
        safe_url, first_ips = resolve_and_validate_url(current_url)
        if not check_robots_allowed(safe_url):
            raise RobotsDisallowedError(
                f"Парсинг адреса '{safe_url}' запрещён правилами robots.txt или файл robots.txt не удалось безопасно проверить."
            )

        resp = requests.get(safe_url, headers=HEADERS, timeout=timeout, allow_redirects=False)

        # Re-check DNS immediately after connection to detect fast DNS rebinding flips
        _, after_ips = resolve_and_validate_url(safe_url)
        if not set(after_ips).intersection(set(first_ips)):
            raise UnsafeURLError("Обнаружено изменение DNS-записи во время запроса (защита от DNS rebinding).")

        if resp.is_redirect and resp.headers.get("Location"):
            current_url = urljoin(safe_url, resp.headers["Location"])
            continue
        return resp, safe_url

    raise UnsafeURLError(f"Превышено допустимое число перенаправлений ({MAX_REDIRECTS}).")


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS parsed_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            code TEXT,
            source_url TEXT NOT NULL,
            summary TEXT,
            content_text TEXT,
            doc_date TEXT,
            metadata_json TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute("PRAGMA table_info(parsed_records)")
    cols = {row[1] for row in cur.fetchall()}
    if "content_text" not in cols:
        cur.execute("ALTER TABLE parsed_records ADD COLUMN content_text TEXT")
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS document_chunks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id INTEGER NOT NULL,
            doc_title TEXT NOT NULL,
            doc_code TEXT,
            doc_date TEXT,
            doc_status TEXT,
            source_url TEXT NOT NULL,
            page_number INTEGER,
            section_ref TEXT,
            chunk_text TEXT NOT NULL,
            FOREIGN KEY (record_id) REFERENCES parsed_records(id) ON DELETE CASCADE
        )
        """
    )
    cur.execute("CREATE INDEX IF NOT EXISTS idx_chunks_record_id ON document_chunks(record_id)")
    conn.commit()
    conn.close()


def save_records(category: str, items: List[Dict[str, Any]]) -> int:
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    for it in items:
        title = str(it.get("title") or it.get("name") or "Без названия")[:300]
        url = str(it.get("url") or "")
        code = it.get("code")
        summary = str(it.get("summary") or it.get("specs") or "")[:1200]
        content_text = str(it.get("content_text") or summary)
        doc_date = it.get("date")
        cur.execute(
            "SELECT id FROM parsed_records WHERE category = ? AND title = ? AND COALESCE(code, '') = ? AND source_url = ?",
            (category, title, code or "", url),
        )
        existing = cur.fetchone()
        doc_status = str(it.get("status") or "Статус не подтверждён (проверьте ЕГФНТД)")
        if existing:
            rec_id = existing[0]
            cur.execute(
                """
                UPDATE parsed_records
                SET code = ?, summary = ?, content_text = ?, doc_date = ?, metadata_json = ?, created_at = ?
                WHERE id = ?
                """,
                (code, summary, content_text, doc_date, json.dumps(it, ensure_ascii=False), now, rec_id),
            )
        else:
            cur.execute(
                """
                INSERT INTO parsed_records (category, title, code, source_url, summary, content_text, doc_date, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (category, title, code, url, summary, content_text, doc_date, json.dumps(it, ensure_ascii=False), now),
            )
            rec_id = cur.lastrowid

        # Rebuild RAG chunks for this record (preserves page_number & section_ref)
        cur.execute("DELETE FROM document_chunks WHERE record_id = ?", (rec_id,))
        page_items = it.get("pages_data")
        chunk_rows = _build_chunks_for_record(
            record_id=rec_id,
            doc_title=title,
            doc_code=code,
            doc_date=doc_date,
            doc_status=doc_status,
            source_url=url,
            full_text=content_text,
            pages_data=page_items,
        )
        if chunk_rows:
            cur.executemany(
                """
                INSERT INTO document_chunks
                (record_id, doc_title, doc_code, doc_date, doc_status, source_url, page_number, section_ref, chunk_text)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                chunk_rows,
            )
    conn.commit()
    conn.close()
    return len(items)


def list_records(category: Optional[str] = None, limit: int = 150) -> List[Dict[str, Any]]:
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if category and category != "all":
        cur.execute(
            "SELECT * FROM parsed_records WHERE category = ? ORDER BY id DESC LIMIT ?",
            (category, limit),
        )
    else:
        cur.execute("SELECT * FROM parsed_records ORDER BY id DESC LIMIT ?", (limit,))
    rows = []
    for r in cur.fetchall():
        d = dict(r)
        if d.get("metadata_json"):
            try:
                d["metadata"] = json.loads(d["metadata_json"])
            except json.JSONDecodeError:
                d["metadata"] = {}
        rows.append(d)
    conn.close()
    return rows




def _extract_section_ref(text: str) -> Optional[str]:
    m = SECTION_REGEX.search(text or "")
    return m.group(1) if m else None


def _split_into_chunks(text: str, max_len: int = 1200, overlap: int = 150) -> List[str]:
    cleaned = (text or "").strip()
    if not cleaned:
        return []
    if len(cleaned) <= max_len:
        return [cleaned]
    chunks: List[str] = []
    start = 0
    while start < len(cleaned):
        end = min(len(cleaned), start + max_len)
        if end < len(cleaned):
            # Prefer splitting on newline or period
            nl = cleaned.rfind("\n", start + 300, end)
            dot = cleaned.rfind(". ", start + 300, end)
            cut = max(nl, dot + 1 if dot > -1 else -1)
            if cut > start:
                end = cut
        part = cleaned[start:end].strip()
        if part:
            chunks.append(part)
        if end >= len(cleaned):
            break
        start = max(start + 1, end - overlap)
    return chunks


def _build_chunks_for_record(
    record_id: int,
    doc_title: str,
    doc_code: Optional[str],
    doc_date: Optional[str],
    doc_status: str,
    source_url: str,
    full_text: str,
    pages_data: Optional[List[Dict[str, Any]]] = None,
) -> List[Tuple[Any, ...]]:
    rows: List[Tuple[Any, ...]] = []
    if pages_data:
        for pg in pages_data:
            pnum = pg.get("page")
            ptxt = pg.get("text") or ""
            for ch in _split_into_chunks(ptxt):
                sec = _extract_section_ref(ch)
                rows.append((record_id, doc_title, doc_code, doc_date, doc_status, source_url, pnum, sec, ch))
    elif full_text:
        for ch in _split_into_chunks(full_text):
            sec = _extract_section_ref(ch)
            rows.append((record_id, doc_title, doc_code, doc_date, doc_status, source_url, None, sec, ch))
    return rows


def retrieve_rag_chunks(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    """
    Full-text RAG retrieval over ALL indexed document_chunks in SQLite (including all PDF pages).
    Scores each chunk by keyword/code/section overlap and returns empty list if no meaningful match.
    """
    init_db()
    tokens = [t.lower() for t in re.findall(r"[a-zA-Zа-яА-ЯёЁәӘғҒқҚңҢөӨұҰүҮһҺіІ0-9.\-]{2,}", query or "")]
    stop = {"что", "как", "где", "для", "или", "при", "это", "все", "про", "над", "под", "без", "из"}
    tokens = [t for t in tokens if t not in stop]
    if not tokens:
        return []

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM document_chunks")
    all_chunks = [dict(r) for r in cur.fetchall()]
    conn.close()

    scored: List[Tuple[float, Dict[str, Any]]] = []
    q_low = (query or "").lower()
    for ch in all_chunks:
        hay_text = (ch.get("chunk_text") or "").lower()
        hay_meta = f"{ch.get('doc_title') or ''} {ch.get('doc_code') or ''} {ch.get('section_ref') or ''}".lower()
        score = 0.0
        for tok in tokens:
            if tok in hay_meta:
                score += 3.0
            if tok in hay_text:
                score += 1.5
        # Exact document code or section boost
        if ch.get("section_ref") and ch["section_ref"].lower() in q_low:
            score += 5.0
        if ch.get("doc_code") and ch["doc_code"].lower() in q_low:
            score += 4.0
        if score > 0:
            ch["score"] = round(score, 2)
            scored.append((score, ch))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [c for _, c in scored[:limit]]

def search_relevant_records(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    all_rows = list_records(limit=120)
    if not all_rows:
        return []
    tokens = [t.lower() for t in re.findall(r"[a-zA-Zа-яА-ЯёЁәӘғҒқҚңҢөӨұҰүҮһҺіІ0-9.\-]{3,}", query or "")]
    if not tokens:
        return all_rows[:limit]
    scored: List[Tuple[int, Dict[str, Any]]] = []
    for row in all_rows:
        hay = " ".join([
            str(row.get("title") or ""),
            str(row.get("code") or ""),
            str(row.get("summary") or ""),
            str(row.get("content_text") or ""),
        ]).lower()
        score = sum(1 for tok in tokens if tok in hay)
        if score > 0:
            scored.append((score, row))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [r for _, r in scored[:limit]] if scored else all_rows[:min(limit, 5)]


def scrape_url(url: str, category: str) -> List[Dict[str, Any]]:
    resp, safe_url = safe_get_with_redirects(url, timeout=15)
    resp.raise_for_status()
    resp.encoding = resp.apparent_encoding or "utf-8"

    soup = BeautifulSoup(resp.text, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    page_title = (soup.title.get_text(strip=True) if soup.title else safe_url)[:200]
    meta_desc = ""
    meta_tag = soup.find("meta", attrs={"name": "description"})
    if meta_tag and meta_tag.get("content"):
        meta_desc = str(meta_tag["content"]).strip()[:400]

    body_text = soup.get_text(" ", strip=True)
    dates = DATE_REGEX.findall(body_text)
    found_date = dates[0] if dates else datetime.now().strftime("%Y-%m-%d")
    parsed_host = urlparse(safe_url).netloc

    results: List[Dict[str, Any]] = []

    if category == "norms":
        codes = list(dict.fromkeys([m.group(0).strip().rstrip(".,;:") for m in NORM_REGEX.finditer(body_text)]))[:20]
        if codes:
            for c in codes:
                results.append(
                    {
                        "code": c,
                        "title": page_title,
                        "category": "СН РК" if "СН" in c.upper() else "СП РК" if "СП" in c.upper() else "ГОСТ",
                        "status": "Извлечено (проверьте ЕГФНТД)",
                        "summary": meta_desc or f"Документ упомянут на странице {parsed_host}",
                        "content_text": body_text[:3500],
                        "date": found_date,
                        "url": safe_url,
                    }
                )
        else:
            results.append(
                {
                    "code": "Источник РК",
                    "title": page_title,
                    "category": "Справочный источник",
                    "status": "Извлечено",
                    "summary": meta_desc or body_text[:320],
                    "content_text": body_text[:3500],
                    "date": found_date,
                    "url": safe_url,
                }
            )
    elif category == "materials":
        tables_summary = []
        for tr in soup.find_all("tr")[:20]:
            cells = [td.get_text(" ", strip=True) for td in tr.find_all(["th", "td"])]
            if len(cells) >= 2:
                tables_summary.append(" | ".join(cells[:5]))
        results.append(
            {
                "name": page_title,
                "title": page_title,
                "supplier": parsed_host,
                "specs": "; ".join(tables_summary[:6]) or meta_desc or body_text[:320],
                "application": "См. первоисточник поставщика",
                "content_text": ("\n".join(tables_summary) + "\n\n" + body_text[:2500]).strip(),
                "date": found_date,
                "url": safe_url,
            }
        )
    else:  # news
        seen = set()
        for a in soup.find_all("a", href=True):
            t = a.get_text(" ", strip=True)
            if 30 <= len(t) <= 180 and t not in seen:
                seen.add(t)
                full_url = urljoin(safe_url, a["href"])
                results.append(
                    {
                        "title": t,
                        "source": parsed_host,
                        "date": found_date,
                        "summary": meta_desc or "Новость извлечена из открытого источника",
                        "content_text": f"{t}\n{meta_desc}\nИсточник: {full_url}",
                        "url": full_url,
                    }
                )
            if len(results) >= 12:
                break
        if not results:
            results.append(
                {
                    "title": page_title,
                    "source": parsed_host,
                    "date": found_date,
                    "summary": meta_desc or body_text[:320],
                    "content_text": body_text[:3500],
                    "url": safe_url,
                }
            )

    save_records(category, results)
    return results


def parse_pdf_bytes(data: bytes, filename: str, keyword: Optional[str] = None) -> Dict[str, Any]:
    text_parts: List[str] = []
    pages_data: List[Dict[str, Any]] = []
    tables_found: List[List[List[str]]] = []
    page_count = 0
    engine = "pdfplumber"

    try:
        import pdfplumber

        with pdfplumber.open(io.BytesIO(data)) as pdf:
            page_count = len(pdf.pages)
            for idx, page in enumerate(pdf.pages, start=1):
                txt = page.extract_text() or ""
                if txt.strip():
                    pages_data.append({"page": idx, "text": txt})
                    text_parts.append(f"--- Страница {idx} ---\n{txt}")
                for tbl in page.extract_tables() or []:
                    clean_tbl = [[str(c or "").strip() for c in row] for row in tbl[:30]]
                    if clean_tbl:
                        tables_found.append(clean_tbl)
    except Exception:
        engine = "PyMuPDF"
        import fitz

        doc = fitz.open(stream=data, filetype="pdf")
        page_count = len(doc)
        for idx, page in enumerate(doc, start=1):
            txt = page.get_text("text") or ""
            if txt.strip():
                pages_data.append({"page": idx, "text": txt})
                text_parts.append(f"--- Страница {idx} ---\n{txt}")

    full_text = "\n\n".join(text_parts)
    matches = []
    if keyword:
        kl = keyword.lower()
        matches = [line.strip() for line in full_text.splitlines() if kl in line.lower()][:40]

    norms_detected = list(dict.fromkeys([m.group(0).strip().rstrip(".,;:") for m in NORM_REGEX.finditer(full_text)]))[:30]
    dates = DATE_REGEX.findall(full_text)
    detected_date = dates[0] if dates else datetime.now().strftime("%Y-%m-%d")

    save_records(
        "pdf",
        [
            {
                "title": filename,
                "code": ", ".join(norms_detected[:4]) or None,
                "url": f"upload://{filename}",
                "status": "Загруженный PDF (актуальность не подтверждена)",
                "summary": full_text[:600],
                "content_text": full_text,
                "pages_data": pages_data,
                "tables_count": len(tables_found),
                "pages": page_count,
                "date": detected_date,
            }
        ],
    )

    return {
        "filename": filename,
        "engine": engine,
        "pages": page_count,
        "indexed_pages": len(pages_data),
        "char_count": len(full_text),
        "text_preview": full_text[:8000],
        "tables": tables_found[:6],
        "norms_detected": norms_detected,
        "keyword_matches": matches,
    }
