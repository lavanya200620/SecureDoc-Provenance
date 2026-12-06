from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.admin_decryption_activity import router as admin_decryption_activity_router
from app.api.v1.admin_documents import router as admin_documents_router
from app.api.v1.admin_investigations import router as admin_investigations_router
from app.api.v1.admin_ledger import router as admin_ledger_router
from app.api.v1.admin_organization import router as admin_organization_router
from app.api.v1.admin_recipients import router as admin_recipients_router
from app.api.v1.admin_reports import router as admin_reports_router
from app.api.v1.auth import router as auth_router
from app.api.v1.health import router as health_router
from app.api.v1.recipient import router as recipient_router
from app.api.v1.super_admin import router as super_admin_router
from app.core.config import settings
from app.db.base import Base
from app.db.migrations import run_additive_migrations
from app.db.session import SessionLocal, engine
import app.models  # noqa: F401
from app.services.auth_service import ensure_initial_admin, ensure_super_admin


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.validate_production_settings()
    Base.metadata.create_all(bind=engine)
    run_additive_migrations(engine)
    if settings.initial_admin_password:
        with SessionLocal() as db:
            ensure_initial_admin(
                db,
                username=settings.initial_admin_username,
                password=settings.initial_admin_password,
                full_name=settings.initial_admin_full_name,
                email=settings.initial_admin_email,
            )
    if settings.super_admin_password:
        with SessionLocal() as db:
            ensure_super_admin(
                db,
                username=settings.super_admin_username,
                password=settings.super_admin_password,
                full_name=settings.super_admin_full_name,
                email=settings.super_admin_email,
            )
    yield


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    application = FastAPI(
        title=settings.app_name,
        version="0.2.0",
        debug=settings.debug,
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.url.path.startswith(f"{settings.api_v1_prefix}/auth") or request.url.path.endswith(
            "/package"
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    application.include_router(health_router)
    application.include_router(health_router, prefix=settings.api_v1_prefix)
    application.include_router(auth_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_recipients_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_organization_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_documents_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_decryption_activity_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_investigations_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_ledger_router, prefix=settings.api_v1_prefix)
    application.include_router(admin_reports_router, prefix=settings.api_v1_prefix)
    application.include_router(super_admin_router, prefix=settings.api_v1_prefix)
    application.include_router(recipient_router, prefix=settings.api_v1_prefix)
    return application


app = create_app()
