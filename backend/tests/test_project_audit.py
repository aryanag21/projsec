"""Tests for one-step ProjectAuditService directory understanding and multi-check audits."""

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def _build_realistic_project(root: Path) -> None:
    """Create a realistic polyglot codebase with manifests, secrets, SAST, Docker, and IaC."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "requirements.txt").write_text(
        "fastapi==0.165.0\nrequests==2.32.3\n", encoding="utf-8"
    )
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "demo-webapp",
                "dependencies": {"react": "^19.0.0"},
                "devDependencies": {"vite": "^8.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (root / "app.py").write_text(
        "import subprocess\n"
        'AWS_KEY = "AKIA1122334455667788"\n'
        "def run_tool(cmd: str):\n"
        "    return subprocess.run(cmd, shell=True)\n"
        "def fetch_user(cur, uid):\n"
        '    return cur.execute(f"SELECT * FROM users WHERE id={uid}")\n',
        encoding="utf-8",
    )
    (root / "web.tsx").write_text(
        "export function Preview({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / ".env").write_text("DATABASE_SECRET=UltraSensitiveDbSecret99\n", encoding="utf-8")
    (root / "Dockerfile").write_text(
        "FROM python:3.12-slim\nUSER root\nCOPY . /app\n", encoding="utf-8"
    )
    (root / "infra").mkdir()
    (root / "infra" / "main.tf").write_text(
        'resource "aws_security_group" "open" { cidr_blocks = ["0.0.0.0/0"] }\n',
        encoding="utf-8",
    )


def test_one_step_project_audit_understands_stack_scans_everything_and_enforces_rbac(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    project_dir = tmp_path / "customer_portal"
    _build_realistic_project(project_dir)

    outside_dir = tmp_path / "unauthorised_other_repo"
    outside_dir.mkdir()
    (outside_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        tc.post(
            "/api/v1/auth/bootstrap",
            json={"username": "admin1", "password": "StrongAdminPass!2026"},
        )
        admin_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "admin1", "password": "StrongAdminPass!2026"},
        ).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        tc.post(
            "/api/v1/auth/users",
            headers=admin_hdr,
            json={"username": "analyst", "password": "StrongAnalystPass!2026", "role": "standard"},
        )
        std_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "analyst", "password": "StrongAnalystPass!2026"},
        ).json()["access_token"]
        std_hdr = {"Authorization": f"Bearer {std_tok}"}

        # Root drive or nonexistent directory cleanly rejected
        assert (
            tc.post(
                "/api/v1/project-audit",
                headers=admin_hdr,
                json={"directory_path": str(tmp_path / "missing_dir")},
            ).status_code
            == 422
        )
        assert (
            tc.post(
                "/api/v1/project-audit",
                headers=admin_hdr,
                json={"directory_path": str(project_dir.anchor)},
            ).status_code
            == 422
        )

        # Standard user cannot auto-audit before admin creates environment/scope
        assert (
            tc.post(
                "/api/v1/project-audit",
                headers=std_hdr,
                json={"directory_path": str(project_dir)},
            ).status_code
            == 403
        )

        # Single-step admin audit with zero pre-configured environment/scope/assets
        resp = tc.post(
            "/api/v1/project-audit",
            headers=admin_hdr,
            json={"directory_path": str(project_dir)},
        )
        assert resp.status_code == 200
        body = resp.json()

        env_id = body["environment_id"]
        profile = body["profile"]
        assert profile["project_name"] == "customer_portal"
        assert profile["files_scanned"] >= 6
        assert "app.py" in profile["audited_files"]
        assert len(body["tool_statuses"]) == 4
        assert "Python" in profile["languages"]
        assert "TypeScript" in profile["languages"]
        assert "Terraform" in profile["languages"]
        assert {"FastAPI", "React", "Vite", "Docker", "Infrastructure-as-Code"}.issubset(
            set(profile["frameworks"])
        )
        assert profile["dependencies_discovered"] >= 4
        assert "builtin_project_audit" in body["scanners_used"]

        # Secret masking holds end-to-end
        raw_dump = json.dumps(body)
        assert "AKIA1122334455667788" not in raw_dump
        assert "UltraSensitiveDbSecret99" not in raw_dump

        categories = {a["category"] for a in body["alerts"]}
        expected_cats = {
            "secret_exposure",
            "sast_weakness",
            "container_misconfig",
            "iac_misconfig",
        }
        assert expected_cats.issubset(categories)
        assert body["alert_counts"]["total"] == len(body["alerts"])

        # Dependencies persisted cleanly
        deps = tc.get(f"/api/v1/environments/{env_id}/dependencies", headers=admin_hdr).json()
        dep_names = {d["name"] for d in deps}
        assert {"fastapi", "requests", "react", "vite"}.issubset(dep_names)

        # Standard user CAN audit the now-authorised directory, but NOT an unapproved sibling folder
        std_ok = tc.post(
            "/api/v1/project-audit",
            headers=std_hdr,
            json={"directory_path": str(project_dir), "environment_id": env_id},
        )
        assert std_ok.status_code == 200
        std_denied = tc.post(
            "/api/v1/project-audit",
            headers=std_hdr,
            json={
                "directory_path": str(outside_dir),
                "environment_id": env_id,
                "authorise_scope": True,
            },
        )
        assert std_denied.status_code == 403


def test_project_audit_runs_installed_external_gitleaks_when_available(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    gl_script = tools_dir / "sim_gitleaks.py"
    gl_script.write_text(
        """import json, sys
from pathlib import Path
args = sys.argv[1:]
if args and args[0] == 'version':
    print('v8.30.1')
    sys.exit(0)
out = Path(args[args.index('--report-path') + 1])
out.write_text(json.dumps([{
    "RuleID": "aws-access-token",
    "Description": "External Gitleaks AWS Key",
    "File": "app.py",
    "StartLine": 2,
    "EndLine": 2,
    "Secret": "AKIA1122334455667788",
    "Commit": "",
    "Entropy": 4.2,
}]), encoding='utf-8')
""",
        encoding="utf-8",
    )
    (tools_dir / "gitleaks.bat").write_text(
        f'@"{sys.executable}" "{gl_script}" %*\n', encoding="utf-8"
    )
    migrated_settings.tools_dir = tools_dir

    project_dir = tmp_path / "ext_proj"
    _build_realistic_project(project_dir)

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        tc.post(
            "/api/v1/auth/bootstrap",
            json={"username": "admin1", "password": "StrongAdminPass!2026"},
        )
        tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "admin1", "password": "StrongAdminPass!2026"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        resp = tc.post(
            "/api/v1/project-audit",
            headers=hdr,
            json={"directory_path": str(project_dir)},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "gitleaks" in body["scanners_used"]
        assert "builtin_project_audit" in body["scanners_used"]
        assert any(a["source_scanner"] == "gitleaks" for a in body["alerts"])
        assert "AKIA1122334455667788" not in json.dumps(body)
