from typing import Any, Dict, Generator, Optional

from sqlalchemy import MetaData, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


settings = get_settings()

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    echo=settings.db_echo,
)

SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def get_db() -> Generator[Session, None, None]:
    """Yields a transactional SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def set_rls_context(
    db: Session,
    *,
    user_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> None:
    """Binds PostgreSQL transaction-local RLS context variables."""
    db.execute(
        text("SELECT set_config('app.current_user_id', :uid, true)"),
        {"uid": user_id or ""},
    )
    db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": tenant_id or ""},
    )


def check_database_health() -> Dict[str, Any]:
    """Performs a live PostgreSQL query and checks current Alembic migration version."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            version_row = conn.execute(text("SELECT version()")).scalar()
            alembic_rev: Optional[str] = None
            try:
                alembic_rev = conn.execute(
                    text("SELECT version_num FROM alembic_version LIMIT 1")
                ).scalar()
            except SQLAlchemyError:
                alembic_rev = None
        return {
            "status": "connected",
            "engine": "postgresql",
            "server_version": str(version_row) if version_row else None,
            "alembic_revision": alembic_rev,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "unavailable",
            "engine": "postgresql",
            "error": str(exc),
            "alembic_revision": None,
        }
