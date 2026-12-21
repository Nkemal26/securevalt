import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.middleware import SecurityHeadersMiddleware

settings = get_settings()
configure_logging(debug=settings.debug)
logger = logging.getLogger("securevault.app")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    logger.info(
        "Starting SecureVault API",
        extra={
            "extra_data": {
                "version": settings.app_version,
                "environment": settings.app_env,
                "aws_s3_configured": settings.aws_s3_configured,
            }
        },
    )
    yield
    logger.info("Shutting down SecureVault API")


def create_application() -> FastAPI:
    app = FastAPI(
        title="SecureVault API",
        description=(
            "Intelligent Zero-Knowledge Cloud Backup, Cybersecurity and "
            "Disaster Recovery Platform REST API."
        ),
        version=settings.app_version,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token"],
    )

    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_application()
