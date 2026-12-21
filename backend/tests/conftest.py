import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.security.rate_limiter import rate_limiter


@pytest.fixture(autouse=True)
def _reset_rate_limiter_each_test() -> None:
    rate_limiter.reset()


@pytest.fixture(scope="module")
def client() -> TestClient:
    with TestClient(app) as test_client:
        yield test_client
