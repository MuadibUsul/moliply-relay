"""Tests for out-of-band, zero-injection Zero-Data-Retention transparency page and audit API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app


def test_transparency_page_and_live_schema_audit():
    with TestClient(app) as client:
        r_html = client.get("/transparency")
        assert r_html.status_code == 200
        assert "零留存透明审计中心" in r_html.text

        r_api = client.get("/api/v1/transparency")
        assert r_api.status_code == 200
        data = r_api.json()
        assert data["zero_content_retention"] is True
        assert data["zero_response_injection"] is True
        assert data["has_content_columns"] is False
        assert data["usage_log_table"] == "relay_usage_logs"
        col_names = {c["name"] for c in data["usage_log_columns"]}
        assert {"request_id", "model", "input_tokens", "output_tokens", "cache_read_tokens"}.issubset(col_names)
        assert not (col_names & {"prompt", "messages", "content", "response_body"})
