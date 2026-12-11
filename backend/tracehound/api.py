"""FastAPI app exposing the pipeline to the web UI."""

from __future__ import annotations

import os
from typing import Annotated, Any

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from tracehound import __version__
from tracehound.models import Alert, Event, Incident, Source, Triage
from tracehound.parsers import UnknownFormatError
from tracehound.scenarios import list_scenarios
from tracehound.service import Tracehound
from tracehound.store import Store
from tracehound.triage import llm_enabled

MAX_UPLOAD_BYTES = int(os.environ.get("TRACEHOUND_MAX_UPLOAD_BYTES", 10 * 1024 * 1024))
HOST_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"


def create_app(engine: Tracehound | None = None) -> FastAPI:
    engine = engine or Tracehound(Store(os.environ.get("TRACEHOUND_DB", "tracehound.db")))
    app = FastAPI(title="Tracehound", version=__version__, description="AI-assisted SIEM investigator")
    origins = [o for o in os.environ.get("TRACEHOUND_CORS_ORIGINS", "http://localhost:5173").split(",") if o]
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"], allow_headers=["Content-Type"]
    )
    app.state.engine = engine

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "ai_triage": llm_enabled(),
            "rules": len(engine.rules),
            "events": engine.store.count_events(),
        }

    @app.post("/api/ingest")
    async def ingest(
        file: Annotated[UploadFile, File()],
        source: Annotated[Source | None, Form()] = None,
        host: Annotated[str | None, Form(pattern=HOST_PATTERN)] = None,
    ) -> dict[str, Any]:
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"file larger than {MAX_UPLOAD_BYTES} bytes")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(400, "file must be UTF-8 text") from None
        try:
            result = engine.ingest(text, source, host)
        except UnknownFormatError as exc:
            raise HTTPException(400, str(exc)) from None
        except (ValueError, KeyError) as exc:
            raise HTTPException(400, f"could not parse file: {exc.__class__.__name__}") from None
        if result.parsed == 0:
            raise HTTPException(400, "no events recognised in this file")
        return result.__dict__

    @app.get("/api/scenarios")
    def scenarios() -> list[dict[str, Any]]:
        return [
            {
                "id": s.id,
                "title": s.title,
                "summary": s.summary,
                "expected_rules": s.expected_rules,
                "files": [{"name": f.name, "source": f.source.value} for f in s.files],
            }
            for s in list_scenarios()
        ]

    @app.post("/api/scenarios/{scenario_id}/replay")
    def replay(scenario_id: str, noise: bool = True) -> dict[str, Any]:
        try:
            return engine.replay(scenario_id, with_noise=noise)
        except KeyError as exc:
            raise HTTPException(404, str(exc.args[0])) from None

    @app.get("/api/events", response_model=list[Event])
    def events(
        source: Source | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[Event]:
        return engine.store.events(source=source.value if source else None, limit=limit, offset=offset)

    @app.get("/api/alerts", response_model=list[Alert])
    def alerts() -> list[Alert]:
        return list(reversed(engine.store.alerts()))

    @app.get("/api/incidents", response_model=list[Incident])
    def incidents() -> list[Incident]:
        return engine.store.incidents()

    @app.get("/api/incidents/{incident_id}")
    def incident(incident_id: str) -> dict[str, Any]:
        inc = engine.store.incident(incident_id)
        if inc is None:
            raise HTTPException(404, "incident not found")
        return {
            "incident": inc.model_dump(mode="json"),
            "alerts": [a.model_dump(mode="json") for a in engine.store.alerts(inc.alert_ids)],
            "timeline": engine.timeline(inc),
        }

    @app.post("/api/incidents/{incident_id}/triage", response_model=Triage)
    def triage(incident_id: str, template: bool = False) -> Triage:
        try:
            return engine.triage(incident_id, force_template=template)
        except KeyError:
            raise HTTPException(404, "incident not found") from None

    @app.get("/api/coverage")
    def coverage() -> list[dict[str, Any]]:
        return engine.coverage()

    @app.post("/api/reset")
    def reset() -> dict[str, str]:
        engine.store.reset()
        return {"status": "cleared"}

    @app.exception_handler(Exception)
    async def unhandled(_request, _exc) -> JSONResponse:  # never leak stack traces
        return JSONResponse({"detail": "internal error"}, status_code=500)

    return app


app = create_app() if os.environ.get("TRACEHOUND_NO_APP") != "1" else None
