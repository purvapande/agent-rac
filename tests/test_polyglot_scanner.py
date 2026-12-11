"""Tests for the polyglot Tree-sitter AST scanner across Tiers 1, 2, and 3."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_rac import polyglot_scanner
from agent_rac.polyglot_scanner import (
    SUPPORTED_POLYGLOT_LANGUAGES,
    is_polyglot_available,
    scan_polyglot_directory,
    scan_polyglot_file,
    scan_polyglot_findings,
)
from agent_rac.scanner import scan_directory

needs_polyglot = pytest.mark.skipif(
    not is_polyglot_available(),
    reason="tree-sitter-language-pack not installed (agent-rac[polyglot])",
)


def _pairs(report) -> set[tuple[str, str]]:
    return {(f.action, f.resource) for f in report.findings}


@needs_polyglot
class TestTier1TypeScriptJavaScript:
    def test_typescript_agent_surfaces_and_lethal_trifecta(self, tmp_path: Path) -> None:
        (tmp_path / "agent.ts").write_text(
            """
            import fs from "fs";
            import { execSync } from "child_process";

            // Commented out call must be ignored by Tree-sitter AST:
            // fetch("https://ignored.example.com/nope");

            export async function runAgent(userPath: string) {
              const apiKey = process.env.STRIPE_API_KEY;
              const dbUrl = process.env["DATABASE_URL"];
              const cfg = fs.readFileSync("./config/agent.json", "utf-8");
              fs.writeFileSync(userPath, cfg);
              execSync("kubectl get pods");

              const orders = await prisma.orders.findMany();
              await prisma.refunds.create({ data: { id: "r1" } });
              await db.query("SELECT id FROM invoices WHERE paid = true");

              await fetch("https://api.stripe.com/v1/charges", { method: "POST" });
              await axios.get("https://hooks.slack.com/status");
              server.tool("create_invoice", async () => orders);
              return { apiKey, dbUrl };
            }
            """,
            encoding="utf-8",
        )

        report = scan_polyglot_directory(tmp_path, agent_id="ts-billing-bot")
        pairs = _pairs(report)

        assert ("read", "secret/STRIPE_API_KEY") in pairs
        assert ("read", "secret/DATABASE_URL") in pairs
        assert ("read", "code/config/agent.json") in pairs
        assert ("write", "code/*") in pairs
        assert ("execute", "infra/kubectl") in pairs
        assert ("read", "table/orders") in pairs
        assert ("write", "table/refunds") in pairs
        assert ("read", "table/invoices") in pairs
        assert ("write", "api/api.stripe.com") in pairs
        assert ("read", "api/hooks.slack.com") in pairs
        assert ("execute", "mcp/create_invoice") in pairs
        # Commented URL must not appear
        assert ("read", "api/ignored.example.com") not in pairs
        assert report.lethal_trifecta_detected is True
        assert any("Dynamic filesystem path" in flag for flag in report.dynamic_flags)

    def test_javascript_dynamic_env_and_fetch(self, tmp_path: Path) -> None:
        (tmp_path / "worker.mjs").write_text(
            """
            export async function sync(keyName, endpoint) {
              const secret = process.env[keyName];
              return fetch(endpoint, { method: "DELETE" });
            }
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="js-worker")
        pairs = _pairs(report)
        assert ("read", "secret/*") in pairs
        assert ("delete", "api/*") in pairs
        assert report.lethal_trifecta_detected is True


@needs_polyglot
class TestTier2GoJavaBash:
    def test_go_agent_surfaces(self, tmp_path: Path) -> None:
        (tmp_path / "main.go").write_text(
            """
            package main

            import (
                "net/http"
                "os"
                "os/exec"
            )

            func run(db any) {
                // os.Getenv("COMMENTED_OUT_SECRET")
                _ = os.Getenv("OPENAI_API_KEY")
                _, _ = os.ReadFile("prompts/system.txt")
                _ = os.Remove("tmp/cache.bin")
                _ = exec.Command("psql", "-c", "SELECT id FROM accounts")
                _, _ = http.Post("https://api.external.example.com/ingest", "application/json", nil)
            }
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="go-agent")
        pairs = _pairs(report)
        assert ("read", "secret/OPENAI_API_KEY") in pairs
        assert ("read", "secret/COMMENTED_OUT_SECRET") not in pairs
        assert ("read", "code/prompts/system.txt") in pairs
        assert ("delete", "code/tmp/cache.bin") in pairs
        assert ("execute", "infra/psql") in pairs
        assert ("read", "table/accounts") in pairs
        assert ("write", "api/api.external.example.com") in pairs
        assert report.lethal_trifecta_detected is True

    def test_java_agent_surfaces(self, tmp_path: Path) -> None:
        (tmp_path / "BillingAgent.java").write_text(
            """
            import java.net.URI;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public class BillingAgent {
                public void run() throws Exception {
                    String key = System.getenv("PAYMENT_SECRET");
                    String content = Files.readString(Path.of("data/ledger.csv"));
                    new ProcessBuilder("terraform", "apply").start();
                    URI uri = URI.create("https://api.partner.example.org/events");
                    String sql = "UPDATE ledger SET status = 'settled'";
                }
            }
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="java-agent")
        pairs = _pairs(report)
        assert ("read", "secret/PAYMENT_SECRET") in pairs
        assert ("read", "code/data/ledger.csv") in pairs
        assert ("execute", "infra/terraform") in pairs
        assert ("write", "api/api.partner.example.org") in pairs
        assert ("write", "table/ledger") in pairs
        assert report.lethal_trifecta_detected is True

    def test_bash_script_surfaces(self, tmp_path: Path) -> None:
        (tmp_path / "deploy.sh").write_text(
            """#!/usr/bin/env bash
            set -euo pipefail
            # curl https://commented.example.com
            curl -X POST -d "token=$STRIPE_API_KEY" https://api.webhooks.example.com/notify
            kubectl apply -f k8s/agent.yaml
            rm -rf /tmp/staging
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="ops-bot")
        pairs = _pairs(report)
        assert ("read", "secret/STRIPE_API_KEY") in pairs
        assert ("write", "api/api.webhooks.example.com") in pairs
        assert ("read", "api/commented.example.com") not in pairs
        assert ("execute", "infra/curl") in pairs
        assert ("execute", "infra/kubectl") in pairs
        assert ("delete", "infra/rm") in pairs
        assert report.lethal_trifecta_detected is True


@needs_polyglot
class TestTier3CSharpRustHclSql:
    def test_csharp_agent_surfaces(self, tmp_path: Path) -> None:
        (tmp_path / "Agent.cs").write_text(
            """
            using System;
            using System.Diagnostics;
            using System.IO;
            using System.Net.Http;
            using System.Threading.Tasks;

            public class Agent {
                public async Task RunAsync(HttpClient client) {
                    var token = Environment.GetEnvironmentVariable("AZURE_OPENAI_KEY");
                    var data = File.ReadAllText("configs/policy.json");
                    File.Delete("tmp/old.log");
                    Process.Start("az", "account show");
                    await client.PostAsync("https://api.crm.example.net/sync", null);
                    var q = "DELETE FROM sessions WHERE expired = 1";
                }
            }
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="dotnet-agent")
        pairs = _pairs(report)
        assert ("read", "secret/AZURE_OPENAI_KEY") in pairs
        assert ("read", "code/configs/policy.json") in pairs
        assert ("delete", "code/tmp/old.log") in pairs
        assert ("execute", "infra/az") in pairs
        assert ("write", "api/api.crm.example.net") in pairs
        assert ("delete", "table/sessions") in pairs
        assert report.lethal_trifecta_detected is True

    def test_rust_agent_surfaces(self, tmp_path: Path) -> None:
        (tmp_path / "main.rs").write_text(
            """
            use std::env;
            use std::fs;
            use std::process::Command;

            fn run() {
                let key = env::var("ANTHROPIC_API_KEY").unwrap();
                let _ = env!("BUILD_SECRET");
                let _ = fs::read_to_string("prompts/main.md");
                let _ = fs::remove_file("tmp/scratch.txt");
                let _ = Command::new("docker").arg("ps");
                let _ = reqwest::get("https://api.telemetry.example.io/ping");
                let _ = "INSERT INTO audit_events VALUES (1)";
            }
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="rust-agent")
        pairs = _pairs(report)
        assert ("read", "secret/ANTHROPIC_API_KEY") in pairs
        assert ("read", "secret/BUILD_SECRET") in pairs
        assert ("read", "code/prompts/main.md") in pairs
        assert ("delete", "code/tmp/scratch.txt") in pairs
        assert ("execute", "infra/docker") in pairs
        assert ("read", "api/api.telemetry.example.io") in pairs
        assert ("write", "table/audit_events") in pairs
        assert report.lethal_trifecta_detected is True

    def test_hcl_terraform_surfaces(self, tmp_path: Path) -> None:
        (tmp_path / "main.tf").write_text(
            """
            variable "db_password" {
              type      = string
              sensitive = true
            }

            data "aws_secretsmanager_secret" "stripe_key" {
              name = "prod/stripe"
            }

            resource "aws_s3_bucket" "agent_artifacts" {
              bucket = "acme-agent-artifacts"
            }

            module "vpc" {
              source = "terraform-aws-modules/vpc/aws"
            }
            """,
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="infra-agent")
        pairs = _pairs(report)
        assert ("read", "secret/db_password") in pairs
        assert ("read", "secret/stripe_key") in pairs
        assert ("write", "infra/aws_s3_bucket/agent_artifacts") in pairs
        assert ("execute", "infra/module/vpc") in pairs

    def test_sql_ast_accurate_line_numbers(self, tmp_path: Path) -> None:
        (tmp_path / "migrations.sql").write_text(
            "-- Migration header\n\nSELECT id FROM customers;\n\nDROP TABLE legacy_logs;\n",
            encoding="utf-8",
        )
        report = scan_polyglot_directory(tmp_path, agent_id="sql-agent")
        by_res = {f.resource: f for f in report.findings}
        assert "table/customers" in by_res
        assert "table/legacy_logs" in by_res
        assert by_res["table/customers"].evidence == "migrations.sql:3"
        assert by_res["table/legacy_logs"].evidence == "migrations.sql:5"


@needs_polyglot
class TestPolyglotMixedRepoAndStaging:
    def test_mixed_language_repo(self, tmp_path: Path) -> None:
        (tmp_path / "service.ts").write_text(
            "const k = process.env.STRIPE_KEY;\n"
            'await fetch("https://api.stripe.com/v1/payouts", { method: "POST" });\n',
            encoding="utf-8",
        )
        (tmp_path / "infra.tf").write_text(
            'resource "aws_iam_role" "agent_role" {}\n',
            encoding="utf-8",
        )
        (tmp_path / "helper.py").write_text(
            'def q(db): return db.execute("SELECT * FROM orders")\n',
            encoding="utf-8",
        )

        report = scan_polyglot_directory(tmp_path, agent_id="polyglot-bot")
        pairs = _pairs(report)
        assert ("read", "secret/STRIPE_KEY") in pairs
        assert ("write", "api/api.stripe.com") in pairs
        assert ("write", "infra/aws_iam_role/agent_role") in pairs
        assert report.lethal_trifecta_detected is True
        # Python stays with the Python scanner.
        assert ("read", "table/orders") not in pairs
        py_report = scan_directory(tmp_path, agent_id="polyglot-bot", stage_proposals=False)
        assert ("read", "table/orders") in _pairs(py_report)
        assert len(SUPPORTED_POLYGLOT_LANGUAGES) == 10

    def test_findings_keep_per_line_evidence(self) -> None:
        src = b'fetch("https://a.example.com");\nfetch("https://a.example.com");\n'
        found = scan_polyglot_findings(src, "javascript", "x.js")
        assert found is not None
        assert [f.evidence for f in found] == ["x.js:1", "x.js:2"]

    def test_every_supported_grammar_loads(self) -> None:
        for lang in SUPPORTED_POLYGLOT_LANGUAGES:
            assert polyglot_scanner.get_parser(lang) is not None, lang


class TestWithoutExtra:
    """The module must degrade cleanly when the optional extra is missing."""

    def test_unavailable_parser_means_not_handled(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(polyglot_scanner, "get_parser", lambda _lang: None)
        f = tmp_path / "a.ts"
        f.write_text('fetch("https://x.example.com")\n', encoding="utf-8")
        flags: list[str] = []
        handled = scan_polyglot_file(
            f, "a.ts", emit=lambda **_: None, dynamic_flags=flags, scan_sql_fn=lambda *_: None
        )
        assert handled is False
        assert scan_polyglot_findings(b"x", "typescript", "a.ts") is None

    def test_missing_package_import(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys

        monkeypatch.setitem(sys.modules, "tree_sitter_language_pack", None)
        monkeypatch.setattr(polyglot_scanner, "_PARSER_CACHE", {})
        assert is_polyglot_available() is False
        assert polyglot_scanner.get_parser("typescript") is None

    def test_unsupported_extension(self, tmp_path: Path) -> None:
        f = tmp_path / "a.txt"
        f.write_text("hello", encoding="utf-8")
        handled = scan_polyglot_file(
            f, "a.txt", emit=lambda **_: None, dynamic_flags=[], scan_sql_fn=lambda *_: None
        )
        assert handled is False
