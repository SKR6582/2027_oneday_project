#!/usr/bin/env python3
"""Unit tests for agentlint.py."""

from __future__ import annotations

import collections
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
CLI = [sys.executable, str(ROOT / "agentlint.py")]
CLEAN_DIR = ROOT / "fixtures" / "clean"
RISKY_DIR = ROOT / "fixtures" / "risky"


def run(*args: str, cwd: Path | None = None) -> tuple[int, str, str]:
    """Run agentlint CLI and return (returncode, stdout, stderr)."""
    proc = subprocess.run(
        [*CLI, *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_json(*args: str, cwd: Path | None = None) -> tuple[int, dict]:
    """Run agentlint CLI with JSON output and parse stdout."""
    code, out, err = run(*args, cwd=cwd)
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"Invalid JSON output (code={code}): {exc}\nSTDOUT:\n{out}\nSTDERR:\n{err}"
        ) from exc
    return code, data


class TestAgentlint(unittest.TestCase):
    """Comprehensive test suite for agentlint CLI."""

    def test_01_version(self) -> None:
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "agentlint 1.0.0")

    def test_02_rules_text(self) -> None:
        code, out, _ = run("rules")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertGreater(len(lines), 1)
        self.assertEqual(lines[0], "agentlint 1.0.0 — rules (14)")
        for idx in range(1, 15):
            self.assertIn(f"AL{idx:03d}", out)

    def test_03_rules_json(self) -> None:
        code, data = run_json("rules", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(data["count"], 14)
        self.assertEqual(len(data["rules"]), 14)
        expected_ids = [f"AL{idx:03d}" for idx in range(1, 15)]
        self.assertEqual([r["id"] for r in data["rules"]], expected_ids)
        expected_keys = {"id", "name", "severity", "reference", "description"}
        for rule in data["rules"]:
            self.assertEqual(set(rule.keys()), expected_keys)

    def test_04_rules_sarif_error(self) -> None:
        code, _, _ = run("rules", "--format", "sarif")
        self.assertEqual(code, 2)

    def test_05_scan_clean_text(self) -> None:
        code, out, _ = run("scan", "fixtures/clean")
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)
        self.assertIn("No findings.", out)

    def test_06_scan_clean_json(self) -> None:
        code, data = run_json("scan", "fixtures/clean", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(data["verdict"], "PASS")
        self.assertIs(data["clean"], True)
        self.assertEqual(data["summary"]["total"], 0)
        self.assertEqual(len(data["artifacts"]), 6)
        kinds = {a["kind"] for a in data["artifacts"]}
        self.assertEqual(kinds, {"agents", "claude", "cursor", "copilot", "skill", "mcp"})
        for art in data["artifacts"]:
            self.assertEqual(art["tokens"], art["bytes"] // 4)

    def test_07_scan_risky_text(self) -> None:
        code, out, _ = run("scan", "fixtures/risky")
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)
        for idx in range(1, 15):
            self.assertIn(f"AL{idx:03d}", out)

    def test_08_scan_risky_json_counts(self) -> None:
        code, data = run_json("scan", "fixtures/risky", "--format", "json")
        self.assertEqual(code, 1)
        summary = data["summary"]
        findings = data["findings"]
        self.assertEqual(summary["total"], len(findings))
        self.assertEqual(
            summary["total"],
            summary["critical"] + summary["high"] + summary["medium"] + summary["low"],
        )
        self.assertGreaterEqual(summary["total"], 25)

        counts = collections.Counter(f["rule_id"] for f in findings)
        for idx in range(1, 15):
            self.assertGreaterEqual(counts[f"AL{idx:03d}"], 1)

        self.assertEqual(counts["AL001"], 2)
        self.assertEqual(counts["AL003"], 2)
        self.assertEqual(counts["AL006"], 1)
        self.assertEqual(counts["AL007"], 2)
        self.assertGreaterEqual(counts["AL008"], 2)
        self.assertEqual(counts["AL009"], 2)
        self.assertEqual(counts["AL011"], 1)
        self.assertEqual(counts["AL013"], 2)
        self.assertEqual(counts["AL014"], 1)

    def test_09_scan_risky_text_verdict_line(self) -> None:
        code, out, _ = run("scan", "fixtures/risky")
        self.assertEqual(code, 1)
        last_line = out.strip().splitlines()[-1]
        self.assertTrue(last_line.startswith("verdict: FAIL (findings:"))
        for sev in ("critical ", "high ", "medium ", "low "):
            self.assertIn(sev, last_line)

    def test_10_scan_json_schema(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        expected_top = {
            "tool",
            "version",
            "mode",
            "target",
            "fail_on",
            "max_tokens",
            "total_budget",
            "verdict",
            "clean",
            "summary",
            "findings",
            "artifacts",
        }
        self.assertTrue(expected_top.issubset(set(data.keys())))
        self.assertEqual(
            set(data["summary"].keys()),
            {"total", "critical", "high", "medium", "low"},
        )
        finding_keys = {
            "rule_id",
            "name",
            "severity",
            "kind",
            "path",
            "line",
            "message",
            "evidence",
        }
        valid_sevs = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        for finding in data["findings"]:
            self.assertEqual(set(finding.keys()), finding_keys)
            self.assertIn(finding["severity"], valid_sevs)

    def test_11_scan_risky_sarif(self) -> None:
        _, json_data = run_json("scan", "fixtures/risky", "--format", "json")
        code, sarif = run_json("scan", "fixtures/risky", "--format", "sarif")
        self.assertEqual(code, 1)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "agentlint")
        self.assertEqual(driver["version"], "1.0.0")
        self.assertEqual(len(driver["rules"]), 14)
        self.assertEqual(
            [r["id"] for r in driver["rules"]],
            [f"AL{idx:03d}" for idx in range(1, 15)],
        )
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(json_data["findings"]))
        for res in results:
            self.assertIn(res["level"], {"error", "warning", "note"})
            self.assertIn("ruleId", res)
            self.assertIn("text", res["message"])
            loc = res["locations"][0]["physicalLocation"]
            self.assertIn("uri", loc["artifactLocation"])
            self.assertIn("startLine", loc["region"])

    def test_12_scan_markdown(self) -> None:
        code, out, _ = run("scan", "fixtures/risky", "--format", "markdown")
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("# agentlint scan — "))
        self.assertIn("| Rule | Severity | Location | Message |", out)
        self.assertIn("**FAIL**", out)

        code_clean, out_clean, _ = run("scan", "fixtures/clean", "--format", "markdown")
        self.assertEqual(code_clean, 0)
        self.assertIn("_No findings._", out_clean)

    def test_13_fail_on_thresholds(self) -> None:
        code_none, data_none = run_json(
            "scan", "fixtures/risky", "--fail-on", "none", "--format", "json"
        )
        self.assertEqual(code_none, 0)
        self.assertEqual(data_none["verdict"], "WARN")

        code_crit, _ = run_json(
            "scan", "fixtures/risky", "--fail-on", "critical", "--format", "json"
        )
        self.assertEqual(code_crit, 1)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "CLAUDE.md").write_text("# Claude\n\nUse Python.\n", encoding="utf-8")
            code_def, data_def = run_json("scan", str(tmp_path), "--format", "json")
            self.assertEqual(code_def, 0)
            self.assertEqual(data_def["verdict"], "WARN")

            code_low, data_low = run_json(
                "scan", str(tmp_path), "--fail-on", "low", "--format", "json"
            )
            self.assertEqual(code_low, 1)
            self.assertEqual(data_low["verdict"], "FAIL")
            self.assertTrue(any(f["rule_id"] == "AL006" for f in data_low["findings"]))

    def test_14_max_tokens_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "AGENTS.md").write_text("x" * 800, encoding="utf-8")
            _, d100 = run_json("scan", str(tmp_path), "--max-tokens", "100", "--format", "json")
            self.assertTrue(any(f["rule_id"] == "AL003" for f in d100["findings"]))

            _, d1000 = run_json("scan", str(tmp_path), "--max-tokens", "1000", "--format", "json")
            self.assertFalse(any(f["rule_id"] == "AL003" for f in d1000["findings"]))

        _, clean_10 = run_json("scan", "fixtures/clean", "--max-tokens", "10", "--format", "json")
        self.assertEqual(clean_10["total_budget"], 30)
        rule_ids = {f["rule_id"] for f in clean_10["findings"]}
        self.assertIn("AL003", rule_ids)
        self.assertIn("AL004", rule_ids)

    def test_15_al001_skill_frontmatter(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al001 = [f for f in data["findings"] if f["rule_id"] == "AL001"]
        deploy = [f for f in al001 if f["path"] == "skills/deploy/SKILL.md"]
        review = [f for f in al001 if f["path"] == "skills/review/SKILL.md"]
        self.assertEqual(len(deploy), 1)
        self.assertEqual(deploy[0]["kind"], "missing-frontmatter")
        self.assertEqual(len(review), 1)
        self.assertEqual(review[0]["kind"], "missing-field")
        self.assertIn("description", review[0]["message"])

    def test_16_al002_broken_reference(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al002 = [
            f
            for f in data["findings"]
            if f["rule_id"] == "AL002" and f["path"] == "CLAUDE.md"
        ]
        self.assertTrue(any("docs/architecture.md" in f["evidence"] for f in al002))

    def test_17_al005_duplicate_paragraphs(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al005 = [f for f in data["findings"] if f["rule_id"] == "AL005"]
        self.assertGreaterEqual(len(al005), 1)
        self.assertTrue(
            any("CLAUDE.md" in f["message"] and "GEMINI.md" in f["message"] for f in al005)
        )

    def test_18_al006_missing_agents_md(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al006 = [f for f in data["findings"] if f["rule_id"] == "AL006"]
        self.assertEqual(len(al006), 1)
        self.assertEqual(al006[0]["path"], ".cursorrules")

    def test_19_al007_unpinned_npx(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al007 = [f for f in data["findings"] if f["rule_id"] == "AL007"]
        self.assertEqual(len(al007), 2)
        self.assertTrue(all(f["path"] == ".mcp.json" for f in al007))
        self.assertTrue(all(f["kind"] == "unpinned-npx" for f in al007))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (tmp_path / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "pkg@1.2.3"]}}}),
                encoding="utf-8",
            )
            _, pinned = run_json("scan", str(tmp_path), "--format", "json")
            self.assertFalse(any(f["rule_id"] == "AL007" for f in pinned["findings"]))

            (tmp_path / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "pkg"]}}}),
                encoding="utf-8",
            )
            _, unpinned = run_json("scan", str(tmp_path), "--format", "json")
            self.assertTrue(any(f["rule_id"] == "AL007" for f in unpinned["findings"]))

    def test_20_al008_deprecated_mcp_package(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al008 = [f for f in data["findings"] if f["rule_id"] == "AL008"]
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in al008))
        combined = "\n".join(f["message"] + " " + f["evidence"] for f in al008)
        self.assertIn("@agent-infra/mcp-server-filesystem", combined)
        self.assertIn("mcp-http-server", combined)

    def test_21_al009_insecure_mcp_endpoint(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al009 = [f for f in data["findings"] if f["rule_id"] == "AL009"]
        kinds = {f["kind"] for f in al009}
        self.assertIn("non-loopback-bind", kinds)
        self.assertIn("unauthenticated-remote-http", kinds)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"local": {"url": "http://127.0.0.1:8765/mcp"}}}),
                encoding="utf-8",
            )
            _, local_data = run_json("scan", str(tmp_path), "--format", "json")
            self.assertFalse(any(f["rule_id"] == "AL009" for f in local_data["findings"]))

    def test_22_al010_secret_masking(self) -> None:
        raw_secrets = [
            "ghp_" + "FAKErisky0123456789abcdefABCDEF",
            "RISKYfixture" + "Passw0rd",
            "sk-proj-" + "FAKErisky0123456789abcdefghijKL",
            "AKIA" + "FAKERISKY1234567",
            "hunter2" + "RISKY",
        ]
        for fmt in ("text", "json", "sarif", "markdown"):
            _, out, _ = run("scan", "fixtures/risky", "--format", fmt)
            for secret in raw_secrets:
                self.assertNotIn(secret, out, f"Unmasked secret in format={fmt}")

        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al010_ev = "\n".join(
            f["evidence"] for f in data["findings"] if f["rule_id"] == "AL010"
        )
        for marker in (
            "[REDACTED:GITHUB_TOKEN]",
            "[REDACTED:CREDENTIAL]",
            "[REDACTED:OPENAI_KEY]",
            "[REDACTED:AWS_ACCESS_KEY]",
            "[REDACTED:URL_USERINFO]",
        ):
            self.assertIn(marker, al010_ev)

    def test_23_al011_hidden_unicode(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al011 = [f for f in data["findings"] if f["rule_id"] == "AL011"]
        self.assertEqual(len(al011), 1)
        self.assertEqual(al011[0]["path"], "CLAUDE.md")
        self.assertIn("<U+200B>", al011[0]["evidence"])

        _, text_out, _ = run("scan", "fixtures/risky", "--format", "text")
        _, json_out, _ = run("scan", "fixtures/risky", "--format", "json")
        for out in (text_out, json_out):
            self.assertNotIn("\u200b", out)
            self.assertNotIn("\u202e", out)

    def test_24_al012_skill_placeholder(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al012_deploy = [
            f
            for f in data["findings"]
            if f["rule_id"] == "AL012" and f["path"] == "skills/deploy/SKILL.md"
        ]
        kinds = {f["kind"] for f in al012_deploy}
        self.assertIn("todo-placeholder", kinds)
        self.assertIn("empty-section", kinds)

    def test_25_al013_conflicting_rules(self) -> None:
        _, data = run_json("scan", "fixtures/risky", "--format", "json")
        al013 = [f for f in data["findings"] if f["rule_id"] == "AL013"]
        kinds = {f["kind"] for f in al013}
        self.assertIn("run", kinds)
        self.assertIn("push-to-main", kinds)

    def test_26_al014_symlink_escape(self) -> None:
        _, risky_data = run_json("scan", "fixtures/risky", "--format", "json")
        al014 = [f for f in risky_data["findings"] if f["rule_id"] == "AL014"]
        self.assertEqual(len(al014), 1)
        self.assertEqual(al014[0]["path"], "skills/escape/outside-link")

        _, clean_data = run_json("scan", "fixtures/clean", "--format", "json")
        self.assertFalse(any(f["rule_id"] == "AL014" for f in clean_data["findings"]))

    def test_27_al014_symlink_boundary_temp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "inside.txt").write_text("ok\n", encoding="utf-8")
            (tmp_path / "outside.txt").write_text("secret\n", encoding="utf-8")
            os.symlink("inside.txt", repo / "inside-link")
            os.symlink("../outside.txt", repo / "outside-link")

            _, data = run_json("scan", str(repo), "--format", "json")
            al014 = [f for f in data["findings"] if f["rule_id"] == "AL014"]
            self.assertEqual(len(al014), 1)
            self.assertEqual(al014[0]["path"], "outside-link")

    def test_28_scan_single_file(self) -> None:
        code, data = run_json("scan", "fixtures/clean/AGENTS.md", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(len(data["artifacts"]), 1)
        self.assertEqual(data["artifacts"][0]["path"], "AGENTS.md")

    def test_29_error_exit_code_2(self) -> None:
        bad_cmds = [
            ("scan", "/nonexistent-al-path"),
            ("scan", "fixtures/clean", "--format", "xml"),
            ("scan", "fixtures/clean", "--fail-on", "extreme"),
            ("scan", "fixtures/clean", "--max-tokens", "0"),
            ("rules", "--format", "sarif"),
            ("map", "fixtures/clean", "--format", "sarif"),
            ("map", "/nonexistent-al"),
        ]
        for args in bad_cmds:
            code, _, _ = run(*args)
            self.assertEqual(code, 2, f"Expected exit 2 for {args}, got {code}")

    def test_30_map_clean_outputs(self) -> None:
        code_txt, out_txt, _ = run("map", "fixtures/clean")
        self.assertEqual(code_txt, 0)
        self.assertIn("agentlint 1.0.0 — map", out_txt)
        self.assertIn("artifacts: 6", out_txt)
        self.assertIn("bytes // 4", out_txt)

        code_json, data = run_json("map", "fixtures/clean", "--format", "json")
        self.assertEqual(code_json, 0)
        self.assertEqual(data["mode"], "map")
        self.assertEqual(data["artifact_count"], 6)
        self.assertEqual(len(data["artifacts"]), 6)
        self.assertEqual(data["total_tokens"], sum(a["tokens"] for a in data["artifacts"]))
        self.assertEqual(sum(data["by_kind"].values()), 6)

        code_md, out_md, _ = run("map", "fixtures/clean", "--format", "markdown")
        self.assertEqual(code_md, 0)
        self.assertTrue(out_md.startswith("# agentlint map — "))
        self.assertIn("## By kind", out_md)
        self.assertIn("## Artifacts", out_md)
        self.assertIn("## Git Co-Authored-By stats", out_md)

    def test_31_map_git_graceful_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, data = run_json("map", tmp, "--format", "json")
            self.assertEqual(code, 0)
            self.assertIs(data["git"]["available"], False)

        code_zero, data_zero = run_json(
            "map", "fixtures/clean", "--git-commits", "0", "--format", "json"
        )
        self.assertEqual(code_zero, 0)
        self.assertIs(data_zero["git"]["available"], False)

        code_neg, _, _ = run("map", "fixtures/clean", "--git-commits", "-1")
        self.assertEqual(code_neg, 2)

    def test_32_init_dry_run(self) -> None:
        agents_file = CLEAN_DIR / "AGENTS.md"
        before_hash = hashlib.sha256(agents_file.read_bytes()).hexdigest()

        code, out, err = run("init", "fixtures/clean", "--dry-run")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("# AGENTS.md"))
        for heading in ("## Repository layout", "## Ground rules", "## Agent files"):
            self.assertIn(heading, out)
        self.assertIn("Languages: Python", out)
        self.assertIn("Test command: `python3 -m unittest discover`", out)
        self.assertIn("Existing agent files:", out)
        self.assertIn("dry-run: nothing written", err)

        after_hash = hashlib.sha256(agents_file.read_bytes()).hexdigest()
        self.assertEqual(before_hash, after_hash)

    def test_33_init_write_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")

            code, out, _ = run("init", str(tmp_path), "--write")
            self.assertEqual(code, 0)
            self.assertTrue(out.startswith("Wrote "))
            agents_path = tmp_path / "AGENTS.md"
            self.assertTrue(agents_path.exists())
            content = agents_path.read_text(encoding="utf-8")
            self.assertIn("# AGENTS.md", content)
            self.assertIn("Languages: Python", content)

            code_dup, _, _ = run("init", str(tmp_path), "--write")
            self.assertEqual(code_dup, 2)
            self.assertEqual(agents_path.read_text(encoding="utf-8"), content)

            custom_out = tmp_path / "CUSTOM.md"
            code_custom, _, _ = run("init", str(tmp_path), "--out", str(custom_out), "--write")
            self.assertEqual(code_custom, 0)
            self.assertTrue(custom_out.exists())

            code_both, _, _ = run("init", str(tmp_path), "--write", "--dry-run")
            self.assertEqual(code_both, 2)

            code_file, _, _ = run("init", str(tmp_path / "app.py"))
            self.assertEqual(code_file, 2)

        code_missing, _, _ = run("init", "/nonexistent-al")
        self.assertEqual(code_missing, 2)

    def test_34_source_hygiene(self) -> None:
        source = (ROOT / "agentlint.py").read_text(encoding="utf-8")
        forbidden = [
            "import socket",
            "http.client",
            "urllib.request",
            "os.system",
            "shell=True",
        ]
        for token in forbidden:
            self.assertNotIn(token, source)

    def test_35_determinism(self) -> None:
        code1, out1, _ = run("scan", "fixtures/risky", "--format", "json")
        code2, out2, _ = run("scan", "fixtures/risky", "--format", "json")
        self.assertEqual(code1, 1)
        self.assertEqual(code2, 1)
        self.assertEqual(out1, out2)


if __name__ == "__main__":
    unittest.main()
