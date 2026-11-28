"""Routes for ingesting and retrieving security events."""

import logging
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.database import (
    get_db,
    get_security_event_by_id,
    insert_security_event,
    list_security_events,
)
from app.models import (
    SecurityEventCreate,
    SecurityEventListResponse,
    SecurityEventResponse,
    SeverityLevel,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/events", tags=["Security Events"])


@router.post(
    "",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a new security event",
)
def create_security_event(
    payload: SecurityEventCreate,
    db: sqlite3.Connection = Depends(get_db),
) -> SecurityEventResponse:
    """Validate and store an incoming security event in SQLite."""
    try:
        return insert_security_event(db, payload)
    except sqlite3.IntegrityError as exc:
        db.rollback()
        logger.warning("Duplicate or constrained event rejected: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A security event with this event_id already exists.",
        ) from exc
    except sqlite3.Error as exc:
        db.rollback()
        logger.exception("Database error while inserting security event.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist security event.",
        ) from exc


@router.get(
    "",
    response_model=SecurityEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="List stored security events",
)
def get_security_events(
    severity: SeverityLevel | None = Query(
        default=None,
        description="Optional severity filter (low, medium, high, critical).",
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
        description="Maximum number of events to return.",
    ),
    offset: int = Query(
        default=0,
        ge=0,
        description="Number of events to skip for pagination.",
    ),
    db: sqlite3.Connection = Depends(get_db),
) -> SecurityEventListResponse:
    """Retrieve stored security events with optional filtering and pagination."""
    try:
        events, total = list_security_events(
            db,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return SecurityEventListResponse(
            events=events,
            total=total,
            limit=limit,
            offset=offset,
        )
    except sqlite3.Error as exc:
        logger.exception("Database error while retrieving security events.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve security events.",
        ) from exc


@router.get(
    "/{event_id}",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve a single security event by ID",
)
def get_security_event(
    event_id: str,
    db: sqlite3.Connection = Depends(get_db),
) -> SecurityEventResponse:
    """Fetch a single stored security event by event_id."""
    try:
        event = get_security_event_by_id(db, event_id)
    except sqlite3.Error as exc:
        logger.exception("Database error while retrieving security event.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve security event.",
        ) from exc

    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event '{event_id}' not found.",
        )
    return event
