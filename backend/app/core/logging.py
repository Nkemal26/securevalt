import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any, Dict


REDACTED_KEYS = {
    "password",
    "password_hash",
    "authorization",
    "token",
    "refresh_token",
    "access_token",
    "secret",
    "aws_secret_access_key",
    "dek",
    "kek",
    "recovery_key",
}


class StructuredJsonFormatter(logging.Formatter):
    """Structured JSON formatter with automatic sensitive-field redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "request_id"):
            payload["request_id"] = getattr(record, "request_id")
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        extra = getattr(record, "extra_data", None)
        if isinstance(extra, dict):
            payload["data"] = {
                k: ("[REDACTED]" if k.lower() in REDACTED_KEYS else v)
                for k, v in extra.items()
            }
        return json.dumps(payload, default=str)


def configure_logging(debug: bool = False) -> None:
    level = logging.DEBUG if debug else logging.INFO
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJsonFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(level)
    root_logger.addHandler(handler)
