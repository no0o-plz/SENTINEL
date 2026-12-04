from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from sentinel.main import mount_frontend


def _frontend_dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text(
        "<!doctype html><div id='sentinel-root'>SENTINEL</div>",
        encoding="utf-8",
    )
    (dist / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")
    (assets / "app.js").write_text("console.log('sentinel');", encoding="utf-8")
    return dist


@pytest.fixture
def static_app(tmp_path: Path) -> FastAPI:
    app = FastAPI()

    @app.get("/api/ping")
    async def ping() -> dict[str, str]:
        return {"status": "ok", "time": datetime.now(UTC).isoformat()}

    assert mount_frontend(app, _frontend_dist(tmp_path))
    return app


async def test_frontend_serves_index_and_spa_fallback(static_app: FastAPI) -> None:
    transport = httpx.ASGITransport(app=static_app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        root = await client.get("/")
        nested = await client.get("/cases/123")

    assert root.status_code == 200
    assert "sentinel-root" in root.text
    assert nested.status_code == 200
    assert "sentinel-root" in nested.text


async def test_frontend_serves_assets_and_preserves_api_404(static_app: FastAPI) -> None:
    transport = httpx.ASGITransport(app=static_app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        asset = await client.get("/assets/app.js")
        favicon = await client.get("/favicon.svg")
        api = await client.get("/api/ping")
        missing_api = await client.get("/api/missing")

    assert asset.status_code == 200
    assert asset.text == "console.log('sentinel');"
    assert favicon.status_code == 200
    assert api.json()["status"] == "ok"
    assert missing_api.status_code == 404
    assert "sentinel-root" not in missing_api.text


def test_mount_frontend_skips_missing_build(tmp_path: Path) -> None:
    assert mount_frontend(FastAPI(), tmp_path / "missing") is False
