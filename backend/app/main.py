from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import auth, events, incidents, ops
from app.core.config import get_settings
from app.core.db import init_db


def create_app() -> FastAPI:
    settings = get_settings()
    init_db()
    app = FastAPI(title="SENTINEL — Agentic Security Operations", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(auth.router, prefix="/api")
    app.include_router(events.router, prefix="/api")
    app.include_router(incidents.router, prefix="/api")
    app.include_router(ops.router, prefix="/api")

    @app.get("/", include_in_schema=False)
    def root():
        from fastapi.responses import RedirectResponse
        return RedirectResponse("http://localhost:5173")

    @app.get("/api/health")
    def health():
        from app.core.llm import LLMClient
        return {"status": "ok", "llm_configured": LLMClient().available}

    return app


app = create_app()
