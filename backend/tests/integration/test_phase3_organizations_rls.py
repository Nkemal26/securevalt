import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.database import SessionLocal, set_rls_context
from app.security.rate_limiter import rate_limiter

STRONG_PW = "Org!SecureVault#2026"


def _register_and_login(client: TestClient, prefix: str) -> tuple[str, dict[str, str], str]:
    rate_limiter.reset()
    email = f"{prefix}.{uuid.uuid4().hex[:8]}@securevault.org"
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": STRONG_PW,
            "full_name": f"{prefix.title()} User",
            "account_type": "organization_member",
        },
    )
    assert reg.status_code == 201
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW})
    assert login.status_code == 200
    token = login.json()["access_token"]
    return email, {"Authorization": f"Bearer {token}"}, login.json()["user"]["id"]


@pytest.fixture(autouse=True)
def reset_rl() -> None:
    rate_limiter.reset()


def test_multi_tenant_isolation_and_postgresql_rls_enforcement(client: TestClient) -> None:
    _, headers_a, _ = _register_and_login(client, "ownerA")
    _, headers_b, _ = _register_and_login(client, "ownerB")

    # Create Organization A and Organization B
    org_a = client.post(
        "/api/v1/organizations",
        json={"name": "Alpha Financial Corp", "dedup_enabled": True},
        headers=headers_a,
    )
    assert org_a.status_code == 201
    org_a_id = org_a.json()["id"]

    org_b = client.post(
        "/api/v1/organizations",
        json={"name": "Beta Healthcare Ltd", "dedup_enabled": False},
        headers=headers_b,
    )
    assert org_b.status_code == 201
    org_b_id = org_b.json()["id"]

    # Create departments in both organizations
    dept_a = client.post(
        f"/api/v1/organizations/{org_a_id}/departments",
        json={"name": "Alpha Treasury"},
        headers=headers_a,
    )
    assert dept_a.status_code == 201
    dept_a_id = dept_a.json()["id"]

    dept_b = client.post(
        f"/api/v1/organizations/{org_b_id}/departments",
        json={"name": "Beta Clinical Records"},
        headers=headers_b,
    )
    assert dept_b.status_code == 201
    dept_b_id = dept_b.json()["id"]

    # API-level cross-tenant access MUST be blocked (403)
    assert client.get(f"/api/v1/organizations/{org_b_id}", headers=headers_a).status_code == 403
    assert (
        client.get(f"/api/v1/organizations/{org_b_id}/departments", headers=headers_a).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/organizations/{org_b_id}/departments/{dept_b_id}", headers=headers_a
        ).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/organizations/{org_a_id}/members", headers=headers_b).status_code
        == 403
    )

    # Database-engine PostgreSQL FORCE ROW LEVEL SECURITY verification (NO WHERE clause!)
    with SessionLocal() as db:
        # Without tenant context -> 0 rows visible
        set_rls_context(db, user_id="", tenant_id="")
        unscoped = db.execute(text("SELECT id FROM departments")).fetchall()
        assert len(unscoped) == 0

        # Bound to Org A -> sees Org A department, NEVER Org B department
        set_rls_context(db, user_id="", tenant_id=org_a_id)
        rows_a = {str(r[0]) for r in db.execute(text("SELECT id FROM departments")).fetchall()}
        assert dept_a_id in rows_a
        assert dept_b_id not in rows_a

        # Bound to Org B -> sees Org B department, NEVER Org A department
        set_rls_context(db, user_id="", tenant_id=org_b_id)
        rows_b = {str(r[0]) for r in db.execute(text("SELECT id FROM departments")).fetchall()}
        assert dept_b_id in rows_b
        assert dept_a_id not in rows_b


def test_invitations_rbac_least_privilege_and_owner_protection(client: TestClient) -> None:
    _, owner_headers, _ = _register_and_login(client, "orgowner")
    auditor_email, auditor_headers, _ = _register_and_login(client, "auditor")
    _, intruder_headers, _ = _register_and_login(client, "intruder")

    org = client.post(
        "/api/v1/organizations",
        json={"name": "Gamma Security Institute"},
        headers=owner_headers,
    ).json()
    org_id = org["id"]

    # Invite auditor
    inv = client.post(
        f"/api/v1/organizations/{org_id}/invitations",
        json={"email": auditor_email, "role_slug": "auditor"},
        headers=owner_headers,
    )
    assert inv.status_code == 201
    invite_token = inv.json()["dev_invitation_token"]
    assert invite_token

    # Wrong user CANNOT steal/accept another user's invitation
    stolen = client.post(
        "/api/v1/organizations/invitations/accept",
        json={"invitation_token": invite_token},
        headers=intruder_headers,
    )
    assert stolen.status_code == 403

    # Invited auditor accepts cleanly
    accepted = client.post(
        "/api/v1/organizations/invitations/accept",
        json={"invitation_token": invite_token},
        headers=auditor_headers,
    )
    assert accepted.status_code == 200
    assert accepted.json()["status"] == "active"

    # Auditor CAN read org & members, CANNOT create departments or invite members
    assert client.get(f"/api/v1/organizations/{org_id}", headers=auditor_headers).status_code == 200
    assert (
        client.post(
            f"/api/v1/organizations/{org_id}/departments",
            json={"name": "Unauthorized Dept"},
            headers=auditor_headers,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/organizations/{org_id}/invitations",
            json={"email": "someone@securevault.org", "role_slug": "backup_admin"},
            headers=auditor_headers,
        ).status_code
        == 403
    )

    # Cannot demote or remove the last active organization_owner
    members = client.get(f"/api/v1/organizations/{org_id}/members", headers=owner_headers).json()
    owner_member = next(m for m in members if m["role_slug"] == "organization_owner")
    demote = client.patch(
        f"/api/v1/organizations/{org_id}/members/{owner_member['id']}",
        json={"role_slug": "auditor"},
        headers=owner_headers,
    )
    assert demote.status_code == 400

    remove_owner = client.delete(
        f"/api/v1/organizations/{org_id}/members/{owner_member['id']}",
        headers=owner_headers,
    )
    assert remove_owner.status_code == 400

    # Organization MFA policy blocks non-MFA member access
    mfa_toggle = client.patch(
        f"/api/v1/organizations/{org_id}",
        json={"require_mfa_for_members": True},
        headers=owner_headers,
    )
    assert mfa_toggle.status_code == 200

    blocked_no_mfa = client.get(f"/api/v1/organizations/{org_id}", headers=auditor_headers)
    assert blocked_no_mfa.status_code == 403
    assert "mfa" in blocked_no_mfa.json()["detail"].lower()
