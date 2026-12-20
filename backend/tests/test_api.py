"""
Automated offline test suite for CONSTRUCT AI v1.3 backend.
Run: python3 -m unittest backend/tests/test_api.py -v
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
import seed_norms


class TestConstructAIParserAndSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        parser_service.DB_PATH = self.tmp_db.name
        parser_service.init_db()

    def tearDown(self):
        if os.path.exists(self.tmp_db.name):
            os.unlink(self.tmp_db.name)

    def test_ssrf_blocks_internal_and_invalid_urls(self):
        blocked = [
            "http://localhost:8000/api/health",
            "http://127.0.0.1/secret",
            "http://192.168.1.10/admin",
            "http://10.0.0.5/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8000/",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "https://user:pass@example.com/",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(parser_service.UnsafeURLError):
                    parser_service.validate_public_url(url)

    @patch("parser_service.requests.get")
    @patch("parser_service.socket.getaddrinfo")
    def test_robots_txt_disallow_blocks_scraping(self, mock_dns, mock_get):
        mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        robots_resp = MagicMock(status_code=200, text="User-agent: *\nDisallow: /private/\n")
        mock_get.return_value = robots_resp
        self.assertFalse(parser_service.check_robots_allowed("https://example.com/private/doc"))

    @patch("parser_service.requests.get")
    @patch("parser_service.socket.getaddrinfo")
    def test_robots_txt_network_error_fails_closed(self, mock_dns, mock_get):
        mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        mock_get.side_effect = parser_service.requests.ConnectionError("unreachable")
        self.assertFalse(parser_service.check_robots_allowed("https://example.com/page"))

    @patch("parser_service.requests.get")
    @patch("parser_service.socket.getaddrinfo")
    def test_robots_txt_404_allows_scraping(self, mock_dns, mock_get):
        mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        mock_get.return_value = MagicMock(status_code=404, text="")
        self.assertTrue(parser_service.check_robots_allowed("https://example.com/page"))

    @patch("parser_service.requests.get")
    @patch("parser_service.socket.getaddrinfo")
    def test_redirect_to_localhost_is_blocked(self, mock_dns, mock_get):
        mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        robots_ok = MagicMock(status_code=404, text="")
        redirect_resp = MagicMock(is_redirect=True, status_code=302, headers={"Location": "http://127.0.0.1/admin"})
        redirect_resp.headers = {"Location": "http://127.0.0.1/admin"}
        mock_get.side_effect = [robots_ok, redirect_resp]
        with self.assertRaises(parser_service.UnsafeURLError):
            parser_service.safe_get_with_redirects("https://example.com/start")

    @patch("parser_service.requests.get")
    @patch("parser_service.socket.getaddrinfo")
    def test_scrape_norms_and_sqlite_persistence(self, mock_dns, mock_get):
        mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        robots_ok = MagicMock(status_code=404, text="")
        html = (
            "<html><head><title>Нормы РК</title>"
            "<meta name='description' content='СН РК 3.02-01-2023 и СП РК 2.03-30-2017'></head>"
            "<body>Документ от 16.06.2023: СН РК 3.02-01-2023 и СП РК 2.03-30-2017</body></html>"
        )
        page_resp = MagicMock(is_redirect=False, status_code=200, text=html, apparent_encoding="utf-8")
        page_resp.raise_for_status = lambda: None
        mock_get.side_effect = [robots_ok, page_resp]

        items = parser_service.scrape_url("https://example.com/norms", "norms")
        self.assertEqual(len(items), 2)
        rows = parser_service.list_records("norms")
        self.assertEqual(len(rows), 2)
        rel = parser_service.search_relevant_records("сейсмические 2.03-30")
        self.assertTrue(any("2.03-30" in (r.get("code") or "") for r in rel))

    def test_sqlite_deduplication_and_update(self):
        parser_service.save_records("materials", [{
            "name": "ECOTON D500",
            "specs": "М25, λ=0.12",
            "url": "https://ecoton.kz/test",
            "date": "2026-01-01"
        }])
        parser_service.save_records("materials", [{
            "name": "ECOTON D500",
            "specs": "М35, λ=0.12",
            "url": "https://ecoton.kz/test",
            "date": "2026-07-10"
        }])
        rows = parser_service.list_records("materials")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["summary"], "М35, λ=0.12")
        self.assertEqual(rows[0]["doc_date"], "2026-07-10")

    def test_pdf_bytes_extraction_with_pypdf_or_mock(self):
        fake_pdf = MagicMock()
        fake_page = MagicMock()
        fake_page.extract_text.return_value = "Проект ЖК по СН РК 3.02-01-2023. Площадь 1200 м²."
        fake_page.extract_tables.return_value = [[["Параметр", "Значение"], ["Площадь", "1200 м²"]]]
        fake_pdf.pages = [fake_page]
        fake_pdf.__enter__ = lambda s: s
        fake_pdf.__exit__ = lambda s, *a: None

        with patch.dict(sys.modules, {"pdfplumber": MagicMock(open=lambda bio: fake_pdf)}):
            res = parser_service.parse_pdf_bytes(b"%PDF-1.4 fake", "test_plan.pdf", keyword="площадь")
        self.assertEqual(res["pages"], 1)
        self.assertIn("СН РК 3.02-01-2023", res["norms_detected"])
        self.assertEqual(len(res["tables"]), 1)
        self.assertEqual(len(res["keyword_matches"]), 1)



    def test_seed_kz_norms_loads_all_12_exact_records(self):
        expected = seed_norms.load_kz_norms_from_file()
        self.assertEqual(len(expected), 12)
        processed = seed_norms.seed_kz_norms()
        self.assertEqual(processed, 12)
        rows = parser_service.list_records("norms", limit=100)
        self.assertEqual(len(rows), 12)
        codes_in_db = {r["code"] for r in rows}
        urls_in_db = {r["source_url"] for r in rows}
        for item in expected:
            self.assertIn(item["code"], codes_in_db)
            self.assertIn(item["url"], urls_in_db)
            matched = next(r for r in rows if r["code"] == item["code"])
            self.assertEqual(matched["doc_date"], item["date"])
            self.assertEqual(matched["metadata"]["status"], item["status"])

    def test_seed_kz_norms_is_idempotent(self):
        seed_norms.seed_kz_norms()
        seed_norms.seed_kz_norms()
        seed_norms.seed_kz_norms()
        rows = parser_service.list_records("norms", limit=100)
        self.assertEqual(len(rows), 12)

    def test_get_records_returns_seeded_norms_without_duplicates(self):
        seed_norms.seed_kz_norms()
        all_rows = parser_service.list_records(category=None, limit=150)
        norm_rows = parser_service.list_records(category="norms", limit=150)
        self.assertEqual(len(all_rows), 12)
        self.assertEqual(len(norm_rows), 12)
        keys = {(r["code"], r["source_url"]) for r in norm_rows}
        self.assertEqual(len(keys), 12)

if __name__ == "__main__":
    unittest.main()
