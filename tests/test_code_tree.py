"""Tests for the onboarding code tree (file -> tools -> resources)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_rac import polyglot_scanner
from agent_rac.code_tree import CodeFile, CodeResource, CodeTool, CodeTree, build_code_tree

needs_polyglot = pytest.mark.skipif(
    not polyglot_scanner.is_polyglot_available(),
    reason="tree-sitter-language-pack not installed (agent-rac[polyglot])",
)


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _file(tree: CodeTree, path: str) -> CodeFile:
    return next(f for f in tree.files if f.path == path)


def _tools(f: CodeFile) -> dict[str, CodeTool]:
    return {t.name: t for t in f.tools}


def _pairs(tool: CodeTool) -> set[tuple[str, str]]:
    return {(r.action, r.resource) for r in tool.resources}


PY_AGENT = """\
import subprocess
import requests
from langchain_core.tools import tool
from agents import function_tool
from mcp.server.fastmcp import FastMCP
from pydantic_ai import Agent
from google.adk.tools import FunctionTool
from agent_rac import guard_tools

mcp = FastMCP("demo")
agent = Agent("openai:gpt-4o")
cfg = open("config/settings.yaml").read()


def _load(db):
    return db.execute("SELECT * FROM customers")


@tool
def lookup_customer(db, cid):
    return _load(db)


@tool("send_report")
def report():
    requests.post("https://hooks.slack.com/services/x", json={})


@function_tool
def run_job():
    subprocess.run(["kubectl", "apply"])


@mcp.tool(name="refund")
def issue_refund(db):
    db.execute("UPDATE payments SET status = 'refunded'")


@mcp.tool()
def plain_mcp():
    return 1


@agent.tool_plain
def read_notes():
    return open("notes/today.txt").read()


@agent.tool
def write_notes(ctx):
    open("notes/out.txt", "w").write("x")


def adk_fn():
    return requests.get("https://api.weather.example.com/v1")


adk = FunctionTool(func=adk_fn)
guarded = guard_tools([lookup_customer])
"""


class TestPython:
    def test_frameworks_and_attribution(self, tmp_path: Path) -> None:
        _write(tmp_path, "repo/agent.py", PY_AGENT)
        tree = build_code_tree(tmp_path, ["repo"], server_name="billing")
        f = _file(tree, "repo/agent.py")
        assert f.status == "parsed"
        assert f.language == "python"
        tools = _tools(f)
        assert {n: t.framework for n, t in tools.items()} == {
            "lookup_customer": "langchain",
            "send_report": "langchain",
            "run_job": "openai-agents",
            "refund": "fastmcp",
            "plain_mcp": "fastmcp",
            "read_notes": "pydantic-ai",
            "write_notes": "pydantic-ai",
            "adk_fn": "adk",
        }
        # SQL reached through a same-file helper (one level deep)
        assert ("read", "table/customers") in _pairs(tools["lookup_customer"])
        assert _pairs(tools["send_report"]) == {("write", "api/hooks.slack.com")}
        assert _pairs(tools["run_job"]) == {("execute", "infra/kubectl")}
        assert _pairs(tools["refund"]) == {("write", "table/payments")}
        assert _pairs(tools["read_notes"]) == {("read", "code/repo/notes/today.txt")}
        assert _pairs(tools["write_notes"]) == {("write", "code/repo/notes/out.txt")}
        assert _pairs(tools["adk_fn"]) == {("read", "api/api.weather.example.com")}
        assert tools["plain_mcp"].resources == []
        # module-level and helper findings stay in module_resources; imports are dropped
        module = {(r.action, r.resource) for r in f.module_resources}
        assert ("read", "code/repo/config/settings.yaml") in module
        assert ("read", "table/customers") in module
        assert not any(r.resource == "code/subprocess" for r in f.module_resources)
        # guarded detection
        assert tools["lookup_customer"].guarded is True
        assert tools["send_report"].guarded is False
        # grant + ordering + evidence
        assert tools["refund"].suggested_grant == {
            "action": "execute",
            "resource": "mcp/billing/refund",
        }
        lines = [t.line_start for t in f.tools]
        assert lines == sorted(lines)
        res = tools["refund"].resources[0]
        assert res.evidence == f"repo/agent.py:{res.line}"
        assert tools["refund"].line_start <= res.line <= tools["refund"].line_end
        assert tree.tool_count == 8
        assert tree.languages == {"python": 1}
        assert tree.root_name == tmp_path.name

    def test_rac_guard_and_guard_wrappers(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "g.py",
            """\
import requests
from agents import function_tool
from agent_rac.integrations.frameworks import guard_openai_tool

@rac.guard(action="read", resource="api/x")
def guarded_plain():
    return requests.get("https://x.example.com/a")

@guard(graph=g, agent_id="a")
@function_tool
def both():
    return 1

@function_tool
def wrapped_later():
    return 2

safe = guard_openai_tool(wrapped_later, graph=g, agent_id="a")
""",
        )
        tools = _tools(_file(build_code_tree(tmp_path, [""]), "g.py"))
        assert tools["guarded_plain"].framework == "rac-guard"
        assert tools["guarded_plain"].guarded is True
        assert _pairs(tools["guarded_plain"]) == {("read", "api/x.example.com")}
        assert tools["both"].framework == "openai-agents"
        assert tools["both"].guarded is True
        assert tools["wrapped_later"].guarded is True

    def test_crewai_and_adk_positional(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "c.py",
            """\
from crewai.tools import tool
from google.adk.tools import FunctionTool

@tool("Search Docs")
def search_docs(q):
    return open("docs/index.md").read()

def get_time():
    return 1

t = FunctionTool(get_time)
""",
        )
        tools = _tools(_file(build_code_tree(tmp_path, [""]), "c.py"))
        assert tools["Search Docs"].framework == "crewai"
        assert tools["get_time"].framework == "adk"
        assert tools["get_time"].guarded is False

    def test_files_without_tools_or_resources_are_omitted(self, tmp_path: Path) -> None:
        _write(tmp_path, "empty.py", "import os\n\nX = 1\n")
        _write(tmp_path, "README.md", "# hi\n")
        tree = build_code_tree(tmp_path, [""])
        assert tree.files == []
        assert tree.languages == {"other": 1, "python": 1}

    def test_syntax_error_marks_error(self, tmp_path: Path) -> None:
        _write(tmp_path, "bad.py", "def (:\n")
        tree = build_code_tree(tmp_path, [""])
        assert _file(tree, "bad.py").status == "error"


TS_SERVER = """\
import { tool } from "ai";
server.tool("create_invoice", async () => {
  await fetch("https://api.stripe.com/v1/invoices", { method: "POST" });
});
server.registerTool("list_files", {}, async () => {
  return fs.readFileSync("./data/index.json");
});
const weather = tool({
  description: "x",
  execute: async () => fetch("https://api.weather.example.com/now"),
});
const tools = {
  search: tool({ execute: async () => helper() }),
};
const t2 = new DynamicStructuredTool({ name: "lookup", func: async () => prisma.orders.findMany() });
const t3 = tool(async () => execSync("git status"), { name: "lc_tool" });
function helper() { return axios.get("https://search.example.com/q"); }
const k = process.env.TOP_SECRET;
"""


@needs_polyglot
class TestTypeScript:
    def test_frameworks_and_attribution(self, tmp_path: Path) -> None:
        _write(tmp_path, "svc/server.ts", TS_SERVER)
        tree = build_code_tree(tmp_path, ["svc"], server_name="ts")
        f = _file(tree, "svc/server.ts")
        assert f.status == "parsed"
        assert f.language == "typescript"
        tools = _tools(f)
        assert {n: t.framework for n, t in tools.items()} == {
            "create_invoice": "mcp-ts",
            "list_files": "mcp-ts",
            "weather": "ai-sdk",
            "search": "ai-sdk",
            "lookup": "langchain",
            "lc_tool": "langchain",
        }
        # the server.tool registration itself is not a resource of the tool
        assert _pairs(tools["create_invoice"]) == {("write", "api/api.stripe.com")}
        assert tools["create_invoice"].line_start == 2
        assert tools["create_invoice"].line_end == 4
        assert _pairs(tools["list_files"]) == {("read", "code/svc/data/index.json")}
        assert _pairs(tools["weather"]) == {("read", "api/api.weather.example.com")}
        assert _pairs(tools["search"]) == {("read", "api/search.example.com")}  # via helper()
        assert _pairs(tools["lookup"]) == {("read", "table/orders")}
        assert _pairs(tools["lc_tool"]) == {("execute", "infra/git")}
        assert all(t.guarded is None for t in f.tools)
        assert tools["lookup"].suggested_grant["resource"] == "mcp/ts/lookup"
        module = {(r.action, r.resource) for r in f.module_resources}
        assert ("read", "secret/TOP_SECRET") in module

    def test_javascript_dedupes_per_tool(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "a.mjs",
            """\
server.tool("ping", async () => {
  await fetch("https://p.example.com/a");
  await fetch("https://p.example.com/b");
});
""",
        )
        tools = _tools(_file(build_code_tree(tmp_path, [""]), "a.mjs"))
        assert len(tools["ping"].resources) == 1
        assert tools["ping"].resources[0].line == 2


@needs_polyglot
class TestOtherLanguages:
    def test_go_mcp_go_handlers(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "main.go",
            """\
package main

func main() {
\tt := mcp.NewTool("fetch_user")
\ts.AddTool(t, handleFetch)
\ts.AddTool(mcp.NewTool("inline"), func(ctx context.Context) error {
\t\t_, _ = os.ReadFile("inline.txt")
\t\treturn nil
\t})
}

func handleFetch(ctx context.Context) error {
\t_, _ = http.Get("https://users.example.com/u")
\treturn nil
}
""",
        )
        tools = _tools(_file(build_code_tree(tmp_path, [""]), "main.go"))
        assert tools["fetch_user"].framework == "mcp-go"
        assert (tools["fetch_user"].line_start, tools["fetch_user"].line_end) == (12, 15)
        assert _pairs(tools["fetch_user"]) == {("read", "api/users.example.com")}
        assert _pairs(tools["inline"]) == {("read", "code/inline.txt")}

    def test_java_tool_annotation(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "Tools.java",
            """\
class Tools {
    @Tool(name = "get_weather", description = "x")
    public String weather(String city) {
        return System.getenv("WEATHER_KEY");
    }
    @Tool
    String other() { return ""; }
    String notATool() { return System.getenv("OTHER"); }
}
""",
        )
        f = _file(build_code_tree(tmp_path, [""]), "Tools.java")
        tools = _tools(f)
        assert set(tools) == {"get_weather", "other"}
        assert tools["get_weather"].framework == "spring-ai"
        assert _pairs(tools["get_weather"]) == {("read", "secret/WEATHER_KEY")}
        assert {r.resource for r in f.module_resources} == {"secret/OTHER"}

    def test_rust_tool_attribute(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "main.rs",
            """\
impl S {
    /// doc
    #[tool(description = "x")]
    async fn get_user(&self) -> String {
        std::fs::read_to_string("users.json").unwrap()
    }
    #[tool(name = "renamed")]
    fn other(&self) { let _ = Command::new("docker"); }
    fn helper(&self) {}
}
""",
        )
        tools = _tools(_file(build_code_tree(tmp_path, [""]), "main.rs"))
        assert set(tools) == {"get_user", "renamed"}
        assert tools["get_user"].framework == "rmcp"
        assert _pairs(tools["get_user"]) == {("read", "code/users.json")}
        assert _pairs(tools["renamed"]) == {("execute", "infra/docker")}

    def test_csharp_mcp_server_tool(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "T.cs",
            """\
public static class T {
    [McpServerTool(Name = "get_forecast"), Description("x")]
    public static string Forecast(string c) { return File.ReadAllText("forecast.json"); }
    [McpServerTool]
    public static string Echo(string m) => m;
}
""",
        )
        tools = _tools(_file(build_code_tree(tmp_path, [""]), "T.cs"))
        assert set(tools) == {"get_forecast", "Echo"}
        assert tools["Echo"].framework == "mcp-csharp"
        assert _pairs(tools["get_forecast"]) == {("read", "code/forecast.json")}

    def test_module_only_files(self, tmp_path: Path) -> None:
        _write(tmp_path, "deploy.sh", "kubectl apply -f k8s.yaml\n")
        _write(tmp_path, "schema.sql", "SELECT id FROM accounts;\n")
        tree = build_code_tree(tmp_path, [""])
        assert {f.path for f in tree.files} == {"deploy.sh", "schema.sql"}
        assert tree.tool_count == 0
        assert ("read", "table/accounts") in {
            (r.action, r.resource) for r in _file(tree, "schema.sql").module_resources
        }


class TestSafetyAndLimits:
    def test_traversal_rejected(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        _write(tmp_path, "outside/x.py", "open('secret.txt')\n")
        with pytest.raises(PermissionError):
            build_code_tree(root, ["../outside"])
        with pytest.raises(PermissionError):
            build_code_tree(root, ["ok", "../../etc"])

    def test_symlink_escape_rejected_and_not_followed(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        outside = tmp_path / "outside"
        _write(outside, "leak.py", "open('secret.txt').read()\n")
        _write(root, "repo/ok.py", "open('fine.txt').read()\n")
        os.symlink(outside, root / "repo" / "linkdir")
        os.symlink(outside / "leak.py", root / "repo" / "leak.py")
        os.symlink(outside, root / "escape")
        tree = build_code_tree(root, ["repo"])
        assert [f.path for f in tree.files] == ["repo/ok.py"]
        with pytest.raises(PermissionError):
            build_code_tree(root, ["escape"])

    def test_ignored_and_dot_dirs_skipped(self, tmp_path: Path) -> None:
        _write(tmp_path, "node_modules/x.py", "open('a.txt').read()\n")
        _write(tmp_path, ".hidden/y.py", "open('b.txt').read()\n")
        _write(tmp_path, "src/z.py", "open('c.txt').read()\n")
        tree = build_code_tree(tmp_path, [""])
        assert [f.path for f in tree.files] == ["src/z.py"]

    def test_max_files_truncation(self, tmp_path: Path) -> None:
        for i in range(5):
            _write(tmp_path, f"f{i}.py", f"open('d{i}.txt').read()\n")
        tree = build_code_tree(tmp_path, [""], max_files=3)
        assert tree.truncated is True
        assert len(tree.files) == 3
        assert [f.path for f in tree.files] == ["f0.py", "f1.py", "f2.py"]
        assert any("Stopped after 3 files" in w for w in tree.warnings)

    def test_too_large(self, tmp_path: Path) -> None:
        _write(tmp_path, "big.py", "open('a.txt').read()\n" + "#" * 200)
        tree = build_code_tree(tmp_path, [""], max_file_bytes=100)
        assert _file(tree, "big.py").status == "too_large"

    def test_duplicate_selection_counted_once(self, tmp_path: Path) -> None:
        _write(tmp_path, "a/x.py", "open('a.txt').read()\n")
        tree = build_code_tree(tmp_path, ["a", "a/x.py", ""])
        assert [f.path for f in tree.files] == ["a/x.py"]
        assert tree.languages == {"python": 1}

    def test_missing_path_warns(self, tmp_path: Path) -> None:
        tree = build_code_tree(tmp_path, ["nope"])
        assert tree.files == []
        assert any("nope" in w for w in tree.warnings)

    def test_parser_missing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(polyglot_scanner, "is_polyglot_available", lambda: False)
        _write(tmp_path, "server.ts", TS_SERVER)
        _write(tmp_path, "agent.py", PY_AGENT)
        tree = build_code_tree(tmp_path, [""])
        assert tree.polyglot_available is False
        assert _file(tree, "server.ts").status == "parser_missing"
        assert _file(tree, "server.ts").tools == []
        py = _file(tree, "agent.py")
        assert py.status == "parsed"
        assert len(py.tools) == 8
        assert any("agent-rac[polyglot]" in w for w in tree.warnings)


# ── Canonical file resources ───────────────────────────────────────────────

_FILES_JS = """\
const fs = require("fs");
server.tool("t", async (p) => {
  fs.readFileSync(".env");
  fs.readFileSync("./.ssh/id_rsa");
  fs.readFileSync("../shared/cfg");
  fs.readFileSync("data/x.csv");
  fs.readFileSync("../../../etc/passwd");
  fs.readFileSync("/etc/hostname");
  fs.readFileSync(p);
});
"""


def _by_name(tool: CodeTool) -> dict[str, CodeResource]:
    return {r.resource: r for r in tool.resources}


def _multi_repo(tmp_path: Path) -> dict[str, CodeResource]:
    root = tmp_path / "scan"
    _write(root, "billing/src/tools.js", _FILES_JS)
    (root / "shared").mkdir()
    tree = build_code_tree(root, ["billing"])
    return _by_name(_tools(_file(tree, "billing/src/tools.js"))["t"])


@needs_polyglot
def test_file_resources_canonical_and_resolved_against_repo(tmp_path: Path) -> None:
    res = _multi_repo(tmp_path)
    env = res["code/billing/.env"]  # dotfile keeps its dot, re-scored as sensitive
    assert env.grantable
    assert env.sensitivity in ("restricted", "control_plane")
    assert env.risk_level != "low"
    assert "code/billing/.ssh/id_rsa" in res
    assert res["code/billing/data/x.csv"].grantable  # against the repo folder
    assert res["code/shared/cfg"].grantable  # ../ inside the scan root
    assert "code/env" not in res
    assert "code/ssh/id_rsa" not in res


@needs_polyglot
def test_outside_workspace_paths_not_grantable(tmp_path: Path) -> None:
    res = _multi_repo(tmp_path)
    outside = {n: r for n, r in res.items() if r.note == "path outside the workspace"}
    assert any(n.endswith("etc/passwd") for n in outside)
    assert any(n.endswith("etc/hostname") for n in outside)
    assert all(not r.grantable and r.risk_level == "critical" for r in outside.values())


@needs_polyglot
def test_dynamic_path_not_grantable(tmp_path: Path) -> None:
    dyn = _multi_repo(tmp_path)["code/*"]
    assert not dyn.grantable
    assert "dynamic path" in (dyn.note or "")


@needs_polyglot
def test_single_root_relative_literal(tmp_path: Path) -> None:
    _write(tmp_path, "t.js", 'server.tool("t", async () => { fs.readFileSync("data/x.csv"); });\n')
    tool = _tools(_file(build_code_tree(tmp_path, ["."]), "t.js"))["t"]
    assert [r.resource for r in tool.resources] == ["code/data/x.csv"]
    assert tool.resources[0].grantable
    assert tool.resources[0].note is None
