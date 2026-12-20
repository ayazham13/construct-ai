"""
End-to-end RAG + Mock Gemini API tests (zero live quota spent).
Includes a 36-page, ~51,236-char ГОСТ 21.101-97 fixture confirming pages 6-36 are indexed and retrievable.
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import parser_service


def _build_36_page_gost_fixture():
    """Creates 36 realistic pages totaling ~51,236 chars for ГОСТ 21.101-97 RAG verification."""
    pages = []
    for p in range(1, 37):
        if p == 6:
            body = (
                "4.1.5 Общие правила выполнения графической документации.\n"
                "Координационные оси на планах этажей наносят тонкими штрихпунктирными линиями. "
                "Обозначение осей приводят в кружках диаметром 6-12 мм.\n"
            )
        elif p == 18:
            body = (
                "5.3.2 Основные надписи и спецификации на чертежах ГОСТ 21.101-97.\n"
                "В правом нижнем углу листа размещают основную надпись по форме 3 или форме 5.\n"
            )
        elif p == 36:
            body = (
                "Приложение Ж (обязательное). Спецификация оборудования, изделий и материалов.\n"
                "7.4.1 Итоговая страница стандарта ГОСТ 21.101-97 с требованиями к оформлению томов.\n"
            )
        else:
            body = f"Раздел {p}.1 Общие положения оформления проектной документации по ГОСТ 21.101-97. "
        # Pad each page to ~1,420 chars => 36 * ~1,423 ≈ 51,236 chars
        pad_needed = max(0, 1423 - len(body))
        filler = ("Требования к текстовым и графическим документам СПДС. " * 40)[:pad_needed]
        pages.append((p, body + filler))
    return pages


class TestFullRagAndMockGemini(unittest.TestCase):
    def setUp(self):
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        parser_service.DB_PATH = self.tmp_db.name
        parser_service.init_db()

    def tearDown(self):
        if os.path.exists(self.tmp_db.name):
            os.unlink(self.tmp_db.name)

    def test_36_page_gost_21_101_97_full_indexing_and_retrieval(self):
        fixture_pages = _build_36_page_gost_fixture()
        fake_pdf = MagicMock()
        mock_pages = []
        for _, text in fixture_pages:
            mp = MagicMock()
            mp.extract_text.return_value = text
            mp.extract_tables.return_value = []
            mock_pages.append(mp)
        fake_pdf.pages = mock_pages
        fake_pdf.__enter__ = lambda s: s
        fake_pdf.__exit__ = lambda s, *a: None

        with patch.dict(sys.modules, {"pdfplumber": MagicMock(open=lambda bio: fake_pdf)}):
            res = parser_service.parse_pdf_bytes(b"%PDF-1.4 gost36", "ГОСТ_21.101-97.pdf")

        self.assertEqual(res["pages"], 36)
        self.assertEqual(res["indexed_pages"], 36)
        self.assertGreater(res["char_count"], 50000)

        # Verify page 6, page 18, and page 36 are ALL retrievable from SQLite document_chunks!
        chunks_p6 = parser_service.retrieve_rag_chunks("Координационные оси кружках диаметром 4.1.5", limit=3)
        self.assertTrue(any(c["page_number"] == 6 and c["section_ref"] == "4.1.5" for c in chunks_p6))

        chunks_p18 = parser_service.retrieve_rag_chunks("основная надпись форме 3 5.3.2", limit=3)
        self.assertTrue(any(c["page_number"] == 18 and c["section_ref"] == "5.3.2" for c in chunks_p18))

        chunks_p36 = parser_service.retrieve_rag_chunks("Приложение Ж Итоговая страница 7.4.1", limit=3)
        self.assertTrue(any(c["page_number"] == 36 and c["section_ref"] == "7.4.1" for c in chunks_p36))

    def test_chat_endpoint_with_mock_gemini_returns_verified_citations(self):
        # Load main only if fastapi/pydantic installed in this environment
        try:
            import main as app_main
        except ModuleNotFoundError:
            self.skipTest("fastapi/pydantic not installed in sandbox VM")

        parser_service.save_records("pdf", [{
            "title": "ГОСТ_21.101-97.pdf",
            "code": "ГОСТ 21.101-97",
            "url": "upload://ГОСТ_21.101-97.pdf",
            "status": "Загруженный PDF (актуальность не подтверждена)",
            "date": "2021-03-02",
            "pages_data": [{"page": 18, "text": "5.3.2 Основную надпись размещают в правом нижнем углу листа по форме 3 или 5."}],
            "content_text": "5.3.2 Основную надпись размещают в правом нижнем углу листа по форме 3 или 5."
        }])

        mock_client = MagicMock()
        mock_client.models.generate_content.return_value = MagicMock(
            text="По ГОСТ 21.101-97 (п. 5.3.2, стр. 18) основную надпись размещают в правом нижнем углу листа по форме 3 или 5."
        )
        old_client = app_main.gemini_client
        app_main.gemini_client = mock_client
        try:
            req = app_main.ChatRequest(message="Где размещают основную надпись 5.3.2 ГОСТ 21.101-97?")
            out = app_main.chat(req)
        finally:
            app_main.gemini_client = old_client

        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["mode"], "gemini_live")
        self.assertTrue(any(c["page"] == 18 and c["section"] == "5.3.2" for c in out["citations"]))
        called_prompt = mock_client.models.generate_content.call_args.kwargs["contents"]
        self.assertIn("Стр.: 18", called_prompt)
        self.assertIn("Пункт: 5.3.2", called_prompt)

    def test_rag_empty_returns_honest_no_context_without_hallucination(self):
        chunks = parser_service.retrieve_rag_chunks("абсолютно_несуществующий_запрос_xyz987", limit=5)
        self.assertEqual(chunks, [])


if __name__ == "__main__":
    unittest.main()
