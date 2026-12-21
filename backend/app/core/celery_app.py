from datetime import datetime, timezone

from celery import Celery

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "securevault",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
)


@celery_app.task(name="securevault.health.ping")
def health_ping() -> dict[str, str]:
    """Diagnostic Celery worker heartbeat task."""
    return {
        "status": "ok",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
