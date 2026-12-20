"""
CONSTRUCT AI — Idempotent seed loader for verified Kazakhstan Construction Norms (KZ_NORMS).
Reads backend/kz_norms_data.json (exact copy of frontend KZ_NORMS) and inserts into SQLite
without creating duplicates. Never alters statuses, codes, dates, or source URLs.
"""
import json
import os
from typing import Any, Dict, List

import parser_service

DATA_PATH = os.path.join(os.path.dirname(__file__), "kz_norms_data.json")


def load_kz_norms_from_file(path: str = DATA_PATH) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("kz_norms_data.json must contain a JSON array of norm records.")
    return data


def seed_kz_norms(path: str = DATA_PATH) -> int:
    """
    Idempotently seeds verified Kazakhstan construction norms into SQLite (category='norms').
    Safe to run repeatedly on startup or manually via `python3 seed_norms.py`.
    Returns the number of records processed from the seed file.
    """
    parser_service.init_db()
    raw_items = load_kz_norms_from_file(path)
    normalized: List[Dict[str, Any]] = []
    for n in raw_items:
        normalized.append(
            {
                "code": n.get("code"),
                "title": n.get("title"),
                "category": n.get("category"),
                "tags": n.get("tags", []),
                "status": n.get("status"),
                "date": n.get("date"),
                "summary": n.get("desc", ""),
                "desc": n.get("desc", ""),
                "content_text": f"{n.get('code', '')} — {n.get('title', '')}. {n.get('desc', '')}",
                "url": n.get("url", ""),
                "seed_source": "KZ_NORMS",
            }
        )
    return parser_service.save_records("norms", normalized)


if __name__ == "__main__":
    count = seed_kz_norms()
    total_in_db = len(parser_service.list_records("norms", limit=500))
    print(f"Processed {count} KZ_NORMS records. Total 'norms' records in SQLite: {total_in_db}")
