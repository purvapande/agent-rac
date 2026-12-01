"""End-to-end tests for the decoupled FastAPI permissions admin API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agent_rac.api.app import create_app


def test_admin_api_user_types_groups_and_agents(oxigraph_tmp_path: Path) -> None:
    app = create_app()
    headers = {"X-User-ID": "admin"}

    with TestClient(app) as client:
        # 1. Health & current-user feature resolution
        assert client.get("/health").json() == {"status": "ok"}
        feats = client.get("/api/features", headers=headers)
        assert feats.status_code == 200
        feat_map = {f["name"]: f["available_actions"] for f in feats.json()}
        assert "view" in feat_map["user_types"]
        assert "view" in feat_map["resource_groups"]

        # 2. Missing caller header is rejected with 401
        assert client.get("/api/permissions/agents").status_code == 401

        # 3. Create, update, and delete a custom user type
        r = client.post(
            "/api/permissions/user-types",
            headers=headers,
            json={
                "name": "auditor",
                "label": "Auditor",
                "feature_actions": {"audit_view": ["view"]},
            },
        )
        assert r.status_code == 201
        types = {t["name"]: t for t in client.get("/api/permissions/user-types").json()}
        assert "auditor" in types
        assert types["auditor"]["is_default"] is False

        r = client.put(
            "/api/permissions/user-types/auditor",
            headers=headers,
            json={
                "label": "Security Auditor",
                "feature_actions": {"audit_view": ["view"], "resource_groups": ["view"]},
            },
        )
        assert r.status_code == 200

        r = client.delete("/api/permissions/user-types/auditor", headers=headers)
        assert r.status_code == 200

        # 4. Create a resource group, grant an agent access, verify, then revoke & delete
        r = client.post(
            "/api/permissions/resource-groups",
            headers=headers,
            json={
                "name": "analytics",
                "label": "Analytics",
                "members": ["table/events"],
            },
        )
        assert r.status_code == 201

        r = client.put(
            "/api/permissions/agents/agent1/groups",
            headers=headers,
            json={"group_permissions": [{"group": "analytics", "actions": ["select"]}]},
        )
        assert r.status_code == 200

        agent_groups = client.get(
            "/api/permissions/agents/agent1/groups", headers=headers
        ).json()
        assert any(g["group"] == "analytics" and "select" in g["actions"] for g in agent_groups)

        # Cannot delete while agent is assigned
        assert client.delete("/api/permissions/resource-groups/analytics", headers=headers).status_code == 409

        # Remove agent permission, then delete succeeds
        client.put(
            "/api/permissions/agents/agent1/groups",
            headers=headers,
            json={"group_permissions": [{"group": "analytics", "actions": []}]},
        )
        assert client.delete("/api/permissions/resource-groups/analytics", headers=headers).status_code == 200

        # 5. Graph dump returns non-empty triples
        graph_rows = client.get("/api/permissions/graph").json()
        assert len(graph_rows) > 0
