from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict[str, str]:
    """Verify API readiness and database connectivity."""
    db.execute(text("SELECT 1"))
    dialect = "sqlite" if settings.database_url.startswith("sqlite") else "postgresql"
    return {
        "status": "ok",
        "service": settings.app_name,
        "database": dialect,
    }
