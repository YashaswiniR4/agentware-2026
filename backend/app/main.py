"""FastAPI application entry point for Phase 1."""

import logging
import os
import sqlite3
import traceback
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.agent.llm_client import clamp_http_client_loggers, redact_secrets_in_text
from app.database import check_db_health, get_connection, get_db, init_db
from app.models import HealthResponse
from app.routes.events import router as events_router
from app.routes.investigations import router as investigations_router
from app.sim_seed import seed_simulated_environment

SERVICE_NAME = os.getenv("APP_NAME", "Autonomous AI Cybersecurity Investigator")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
clamp_http_client_loggers()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema and simulated SOC environment on startup."""
    clamp_http_client_loggers()
    init_db()
    conn = get_connection()
    try:
        seed_simulated_environment(conn)
    finally:
        conn.close()
    logger.info("SQLite database and simulated SOC fixtures initialized.")
    yield


app = FastAPI(
    title=SERVICE_NAME,
    version="0.2.0",
    description="Autonomous AI Cybersecurity Investigator backend with bounded tool-using agent, safety policy, and auditable reporting.",
    lifespan=lifespan,
)


def _get_cors_origins() -> list[str]:
    raw = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    origins = [item.strip() for item in raw.split(",") if item.strip() and item.strip() != "*"]
    return origins or ["http://localhost:5173", "http://127.0.0.1:5173"]


app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-Operator-Key"],
)

app.include_router(events_router)
app.include_router(investigations_router)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Return a clean JSON error response for unexpected server failures with secret-free logs."""
    safe_summary = redact_secrets_in_text(f"{type(exc).__name__}: {exc}")
    safe_trace = redact_secrets_in_text(traceback.format_exc())
    logger.error("Unhandled server exception: %s\n%s", safe_summary, safe_trace)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected internal server error occurred."},
    )


@app.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    tags=["Health"],
    summary="Check API and SQLite health",
)
def health_check(db: sqlite3.Connection = Depends(get_db)) -> HealthResponse:
    """Verify the service is running and SQLite responds to queries."""
    try:
        is_healthy = check_db_health(db)
    except sqlite3.Error as exc:
        logger.exception("Health check database failure.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable.",
        ) from exc

    if not is_healthy:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database health check failed.",
        )

    return HealthResponse(
        status="ok",
        service=SERVICE_NAME,
        database="connected",
    )
