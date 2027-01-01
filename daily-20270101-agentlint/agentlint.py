#!/usr/bin/env python3
"""agentlint: Static security and quality linter for AI agent artifacts."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, NoReturn
import urllib.parse

VERSION = "1.0.0"

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "coverage",
    }
)

SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULES: tuple[dict[str, str], ...] = (
    {
        "id": "AL001",
        "name": "skill-frontmatter",
        "severity": "HIGH",
        "reference": "Agent Skills",
        "short": "Missing SKILL.md frontmatter or required fields",
        "description": "SKILL.md YAML frontmatter is missing or lacks required fields (name, description).",
    },
    {
        "id": "AL002",
        "name": "broken-reference",
        "severity": "MEDIUM",
        "reference": "-",
        "short": "Broken relative file or path reference",
        "description": "Relative file or path reference inside an agent artifact does not exist.",
    },
    {
        "id": "AL003",
        "name": "single-token-budget",
        "severity": "MEDIUM",
        "reference": "-",
        "short": "Single artifact exceeds token budget",
        "description": "Single artifact estimated token count (bytes // 4) exceeds the per-artifact budget.",
    },
    {
        "id": "AL004",
        "name": "total-token-budget",
        "severity": "LOW",
        "reference": "-",
        "short": "Total artifacts exceed repository token budget",
        "description": "Total estimated tokens (bytes // 4) across all artifacts exceed the repository budget.",
    },
    {
        "id": "AL005",
        "name": "duplicate-paragraphs",
        "severity": "MEDIUM",
        "reference": "-",
        "short": "Excessive duplicate long paragraphs across artifacts",
        "description": "Long paragraphs are heavily duplicated across agent instruction files, creating sync drift risk.",
    },
    {
        "id": "AL006",
        "name": "missing-agents-md",
        "severity": "LOW",
        "reference": "AGENTS.md",
        "short": "Missing AGENTS.md alongside other agent files",
        "description": "AGENTS.md is missing while CLAUDE.md, GEMINI.md, or .cursorrules exist.",
    },
    {
        "id": "AL007",
        "name": "unpinned-npx",
        "severity": "HIGH",
        "reference": "-",
        "short": "Unpinned npx package version in MCP config",
        "description": "MCP configuration launches an npx package without a pinned semantic version.",
    },
    {
        "id": "AL008",
        "name": "deprecated-mcp-package",
        "severity": "CRITICAL",
        "reference": "CVE-2026-150238",
        "short": "Known vulnerable or deprecated MCP package",
        "description": "MCP configuration references a known vulnerable or deprecated npm package.",
    },
    {
        "id": "AL009",
        "name": "insecure-mcp-endpoint",
        "severity": "HIGH",
        "reference": "CVE-2026-150238",
        "short": "Insecure or non-loopback MCP HTTP/SSE endpoint",
        "description": "MCP HTTP/SSE configuration binds to a non-loopback address or uses unauthenticated/plaintext remote http://.",
    },
    {
        "id": "AL010",
        "name": "hardcoded-secret",
        "severity": "CRITICAL",
        "reference": "-",
        "short": "Hardcoded secret or credential in artifact",
        "description": "Hardcoded secret, token, or credential pattern detected in an agent artifact or MCP config.",
    },
    {
        "id": "AL011",
        "name": "hidden-unicode",
        "severity": "HIGH",
        "reference": "CVE-2021-42574",
        "short": "Hidden Unicode or bidirectional control character",
        "description": "Hidden Unicode, zero-width, or bidirectional control character detected in an artifact.",
    },
    {
        "id": "AL012",
        "name": "skill-placeholder",
        "severity": "MEDIUM",
        "reference": "-",
        "short": "Unresolved TODO/FIXME or empty section in SKILL.md",
        "description": "SKILL.md body contains unresolved TODO/FIXME placeholders or empty markdown sections.",
    },
    {
        "id": "AL013",
        "name": "conflicting-rules",
        "severity": "LOW",
        "reference": "-",
        "short": "Conflicting directive patterns across agent files",
        "description": "Conflicting positive and negative directive patterns exist across agent instruction files.",
    },
    {
        "id": "AL014",
        "name": "symlink-escape",
        "severity": "MEDIUM",
        "reference": "-",
        "short": "Symlink points outside repository root",
        "description": "A symbolic link within the scanned directory resolves outside the repository root.",
    },
)

RULE_MAP: dict[str, dict[str, str]] = {r["id"]: r for r in RULES}

AGENT_DOC_KINDS: frozenset[str] = frozenset(
    {"agents", "claude", "gemini", "skill", "cursor", "copilot", "windsurf"}
)
DUP_CHECK_KINDS: frozenset[str] = frozenset(
    {"agents", "claude", "gemini", "cursor", "copilot", "windsurf"}
)

REF_EXTENSIONS: tuple[str, ...] = (
    ".md",
    ".mdc",
    ".py",
    ".sh",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".txt",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    ".cfg",
    ".ini",
    ".rst",
    ".lock",
    ".rules",
    ".env",
)

BAD_REF_CHARS: frozenset[str] = frozenset("*<>{}$|?=:;,()\"'[]\\")

# Secret masking patterns (applied in order, idempotent)
_RE_GITHUB_MASK = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})\b"
)
_RE_OPENAI_MASK = re.compile(
    r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{10,}\b"
)
_RE_AWS_MASK = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_RE_SLACK_MASK = re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")
_RE_JWT_MASK = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_RE_PRIVKEY_MASK = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)
_RE_BEARER_MASK = re.compile(
    r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]{8,}=*"
)
_RE_URL_USERINFO_MASK = re.compile(
    r"(https?://)(?!\[REDACTED:[A-Z0-9_]+\]@)[^/\s:@]+:[^/\s@]+@"
)
_RE_CLI_CRED_MASK = re.compile(
    r"(?i)(--?(?:token|api-key|apikey|password|passwd|secret|access-token)[= ])"
    r"(?!\[REDACTED:[A-Z0-9_]+\])([^\s\"']+)"
)
_RE_CRED_ASSIGN_MASK = re.compile(
    r"(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key|"
    r"client[_-]?secret|password|passwd|secret|token)\b"
    r"(\s*[:=]\s*)([\"']?)([A-Za-z0-9+/_.\-]{12,})\3"
)
_RE_ENV_ASSIGN_MASK = re.compile(
    r"(?m)^([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY)[A-Z0-9_]*\s*[=:]\s*)"
    r"(?!\[REDACTED:[A-Z0-9_]+\])([^\s\"'#$<>{}]{6,})"
)

# AL010 detection patterns
_SPECIFIC_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "github-token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
        ),
    ),
    (
        "openai-key",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
    ),
    (
        "private-key",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    (
        "bearer-token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*"),
    ),
    ("url-userinfo", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@[^\s/]+")),
)

_RE_CRED_ASSIGN_1 = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key|"
    r"client[_-]?secret|password|passwd|secret|token)\b\s*[:=]\s*"
    r"[\"']?([A-Za-z0-9+/_.\-]{12,})[\"']?"
)
_RE_CRED_ASSIGN_2 = re.compile(
    r"(?m)^([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY)[A-Z0-9_]*\s*[=:]\s*)"
    r"([^\s\"'#$<>{}]{6,})"
)

_RE_PINNED_SEMVER = re.compile(r"^\d+\.\d+\.\d+[A-Za-z0-9.+-]*$")
_RE_FRONTMATTER_KV = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_RE_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_RE_TODO_FIXME = re.compile(r"\b(?:TODO|FIXME)\b")
_RE_CODE_SPAN = re.compile(r"`([^`\n]+)`")
_RE_MD_LINK = re.compile(r"\[[^\]]*\]\(([^)\n]+)\)")

_CONFLICT_TOPICS: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = (
    (
        "run",
        re.compile(r"(?i)\b(?:always|must|automatically)\s+run\b"),
        re.compile(r"(?i)\b(?:never|do\s+not|don't|must\s+not)\s+run\b"),
    ),
    (
        "push-to-main",
        re.compile(
            r"(?i)\balways\s+push\b[^\n]*\bmain\b|\bpush\s+(?:directly\s+)?to\s+main\b"
        ),
        re.compile(
            r"(?i)\b(?:never|do\s+not|don't|must\s+not)\s+push\b[^\n]*\bmain\b"
        ),
    ),
    (
        "force-push",
        re.compile(
            r"(?i)\b(?:always|allowed?|ok(?:ay)?\s+to)\b[^\n]*\bforce[- ]?push\b"
        ),
        re.compile(
            r"(?i)\b(?:never|do\s+not|don't|must\s+not)\b[^\n]*\bforce[- ]?push\b"
        ),
    ),
)


class _AgentLintParser(argparse.ArgumentParser):
    """ArgumentParser that emits single-line agentlint errors and exits with 2."""

    def error(self, message: str) -> NoReturn:
        sys.stderr.write(f"agentlint: error: {message}\n")
        sys.exit(2)


def fail_error(message: str) -> NoReturn:
    """Print an agentlint error to stderr and exit with code 2."""
    sys.stderr.write(f"agentlint: error: {message}\n")
    sys.exit(2)


def est_tokens(text: str) -> int:
    """Estimate token count as UTF-8 byte length // 4."""
    return len(text.encode("utf-8")) // 4


def mask_secrets(text: str) -> str:
    """Redact secret-like values idempotently using [REDACTED:<TYPE>]."""
    out = _RE_GITHUB_MASK.sub("[REDACTED:GITHUB_TOKEN]", text)
    out = _RE_OPENAI_MASK.sub("[REDACTED:OPENAI_KEY]", out)
    out = _RE_AWS_MASK.sub("[REDACTED:AWS_ACCESS_KEY]", out)
    out = _RE_SLACK_MASK.sub("[REDACTED:SLACK_TOKEN]", out)
    out = _RE_JWT_MASK.sub("[REDACTED:JWT]", out)
    out = _RE_PRIVKEY_MASK.sub("[REDACTED:PRIVATE_KEY]", out)
    out = _RE_BEARER_MASK.sub(r"\1[REDACTED:BEARER]", out)
    out = _RE_URL_USERINFO_MASK.sub(r"\1[REDACTED:URL_USERINFO]@", out)
    out = _RE_CLI_CRED_MASK.sub(r"\1[REDACTED:CREDENTIAL]", out)
    out = _RE_CRED_ASSIGN_MASK.sub(r"\1\2\3[REDACTED:CREDENTIAL]\3", out)
    out = _RE_ENV_ASSIGN_MASK.sub(r"\1[REDACTED:CREDENTIAL]", out)
    return out


def make_finding(
    rule_id: str,
    kind: str,
    path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> dict[str, Any]:
    """Create a normalized finding dictionary with masked message and evidence."""
    rule = RULE_MAP[rule_id]
    masked_ev = mask_secrets(evidence.strip())[:160] if evidence else ""
    return {
        "rule_id": rule_id,
        "name": rule["name"],
        "severity": rule["severity"],
        "kind": kind,
        "path": path,
        "line": line,
        "message": mask_secrets(message),
        "evidence": masked_ev,
    }


def classify_artifact(rel_posix: str) -> str | None:
    """Classify an artifact by its relative POSIX path or basename."""
    parts = rel_posix.split("/")
    base = parts[-1].lower()
    if base == "agents.md":
        return "agents"
    if base == "claude.md":
        return "claude"
    if base == "gemini.md":
        return "gemini"
    if base == "skill.md":
        return "skill"
    if base == ".cursorrules":
        return "cursor"
    for idx in range(len(parts) - 2):
        if parts[idx].lower() == ".cursor" and parts[idx + 1].lower() == "rules":
            return "cursor"
    if rel_posix.lower() == ".github/copilot-instructions.md":
        return "copilot"
    if base == ".windsurfrules":
        return "windsurf"
    if base in {"mcp.json", ".mcp.json", "server.json"}:
        return "mcp"
    return None


def _read_text_file(abs_path: Path) -> tuple[str, int] | None:
    """Read a UTF-8 non-binary file, returning (text, byte_count) or None."""
    try:
        raw = abs_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text, len(raw)


def discover(target: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Discover artifacts and symlink-escape findings under target.

    Returns (artifacts, symlink_findings, is_dir_scan).
    """
    artifacts: list[dict[str, Any]] = []
    symlink_findings: list[dict[str, Any]] = []

    if target.is_file():
        rel_posix = target.name
        kind = classify_artifact(rel_posix)
        if kind is not None:
            loaded = _read_text_file(target)
            if loaded is not None:
                text, nbytes = loaded
                artifacts.append(
                    {
                        "path": rel_posix,
                        "abs_path": target,
                        "kind": kind,
                        "bytes": nbytes,
                        "tokens": nbytes // 4,
                        "text": text,
                    }
                )
        return artifacts, symlink_findings, False

    real_root = os.path.realpath(target)
    root_prefix = real_root + os.sep

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname in SKIP_DIRS:
                continue
            full_d = Path(dirpath) / dname
            if full_d.is_symlink():
                _check_symlink_escape(
                    full_d, target, real_root, root_prefix, symlink_findings
                )
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            full_f = Path(dirpath) / fname
            if full_f.is_symlink():
                _check_symlink_escape(
                    full_f, target, real_root, root_prefix, symlink_findings
                )
                continue
            rel_posix = full_f.relative_to(target).as_posix()
            kind = classify_artifact(rel_posix)
            if kind is None:
                continue
            loaded = _read_text_file(full_f)
            if loaded is None:
                continue
            text, nbytes = loaded
            artifacts.append(
                {
                    "path": rel_posix,
                    "abs_path": full_f,
                    "kind": kind,
                    "bytes": nbytes,
                    "tokens": nbytes // 4,
                    "text": text,
                }
            )

    artifacts.sort(key=lambda a: a["path"])
    return artifacts, symlink_findings, True


def _check_symlink_escape(
    link_path: Path,
    root: Path,
    real_root: str,
    root_prefix: str,
    findings: list[dict[str, Any]],
) -> None:
    """Check AL014 for a symlink encountered during directory traversal."""
    resolved = os.path.realpath(link_path)
    if resolved != real_root and not resolved.startswith(root_prefix):
        try:
            target_str = os.readlink(link_path)
        except OSError:
            target_str = resolved
        rel = link_path.relative_to(root).as_posix()
        findings.append(
            make_finding(
                "AL014",
                "symlink-escape",
                rel,
                1,
                f"symlink points outside repository root: {target_str}",
                f"{rel} -> {target_str}",
            )
        )


def _split_skill_frontmatter(lines: list[str]) -> tuple[dict[str, str] | None, int]:
    """Parse YAML frontmatter in SKILL.md.

    Returns (parsed_fields_or_None, body_start_line_index_0_based).
    """
    if not lines or lines[0].strip() != "---":
        return None, 0
    close_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            close_idx = idx
            break
    if close_idx is None:
        return None, 0
    fields: dict[str, str] = {}
    for line in lines[1:close_idx]:
        m = _RE_FRONTMATTER_KV.match(line)
        if m:
            key = m.group(1).strip()
            val = m.group(2).strip().strip("\"'").strip()
            fields[key] = val
    return fields, close_idx + 1


def check_al001_and_al012(art: dict[str, Any]) -> list[dict[str, Any]]:
    """Run AL001 (skill-frontmatter) and AL012 (skill-placeholder) on SKILL.md."""
    findings: list[dict[str, Any]] = []
    lines = art["text"].splitlines()
    fields, body_start = _split_skill_frontmatter(lines)

    if fields is None:
        findings.append(
            make_finding(
                "AL001",
                "missing-frontmatter",
                art["path"],
                1,
                "SKILL.md is missing YAML frontmatter with required fields: name, description",
            )
        )
    else:
        for req_field in ("name", "description"):
            if not fields.get(req_field):
                findings.append(
                    make_finding(
                        "AL001",
                        "missing-field",
                        art["path"],
                        1,
                        f"SKILL.md frontmatter is missing required field '{req_field}'",
                    )
                )

    for idx in range(body_start, len(lines)):
        line = lines[idx]
        line_no = idx + 1
        if _RE_TODO_FIXME.search(line):
            findings.append(
                make_finding(
                    "AL012",
                    "todo-placeholder",
                    art["path"],
                    line_no,
                    "unresolved TODO/FIXME placeholder left in SKILL.md",
                    line,
                )
            )
        m_head = _RE_HEADING.match(line)
        if m_head:
            heading_text = m_head.group(2).strip()
            next_nonblank: str | None = None
            for look_idx in range(idx + 1, len(lines)):
                if lines[look_idx].strip():
                    next_nonblank = lines[look_idx]
                    break
            if next_nonblank is None or _RE_HEADING.match(next_nonblank):
                findings.append(
                    make_finding(
                        "AL012",
                        "empty-section",
                        art["path"],
                        line_no,
                        f"SKILL.md section '{heading_text}' is empty",
                        line,
                    )
                )

    return findings


def _normalize_ref_candidate(raw: str, is_md_link: bool) -> str | None:
    """Normalize and validate a relative path reference candidate."""
    cand = raw.strip()
    cand = cand.split("#", 1)[0].split("?", 1)[0]
    if not cand or any(ch.isspace() for ch in cand):
        return None
    low = cand.lower()
    if low.startswith(("http://", "https://", "mailto:", "ftp://")):
        return None
    if cand.startswith(("/", "~", "#", "-")):
        return None
    if any(ch in BAD_REF_CHARS for ch in cand):
        return None
    if is_md_link:
        base = os.path.basename(cand.rstrip("/"))
        has_ext = "." in base and base not in {".", ".."}
        if "/" not in cand and not has_ext:
            return None
        return cand
    if "/" in cand or low.endswith(REF_EXTENSIONS):
        return cand
    return None


def check_al002(art: dict[str, Any]) -> list[dict[str, Any]]:
    """Run AL002 (broken-reference) on non-MCP agent artifacts."""
    findings: list[dict[str, Any]] = []
    art_dir = art["abs_path"].parent
    for line_no, line in enumerate(art["text"].splitlines(), start=1):
        seen_on_line: set[str] = set()
        candidates: list[str] = []
        for m in _RE_CODE_SPAN.finditer(line):
            norm = _normalize_ref_candidate(m.group(1), is_md_link=False)
            if norm is not None:
                candidates.append(norm)
        for m in _RE_MD_LINK.finditer(line):
            norm = _normalize_ref_candidate(m.group(1), is_md_link=True)
            if norm is not None:
                candidates.append(norm)
        for cand in candidates:
            if cand in seen_on_line:
                continue
            seen_on_line.add(cand)
            if not os.path.exists(os.path.join(art_dir, cand)):
                findings.append(
                    make_finding(
                        "AL002",
                        "broken-reference",
                        art["path"],
                        line_no,
                        f"referenced path '{cand}' does not exist",
                        line,
                    )
                )
    return findings


def check_al003_and_al004(
    artifacts: list[dict[str, Any]], max_tokens: int
) -> list[dict[str, Any]]:
    """Run AL003 (single-token-budget) and AL004 (total-token-budget)."""
    findings: list[dict[str, Any]] = []
    for art in artifacts:
        tokens = art["tokens"]
        if tokens > max_tokens:
            findings.append(
                make_finding(
                    "AL003",
                    "single-token-budget",
                    art["path"],
                    1,
                    f"estimated {tokens} tokens (bytes // 4) exceeds per-artifact budget of {max_tokens}",
                    f"bytes={art['bytes']} tokens={tokens} budget={max_tokens}",
                )
            )

    total_budget = max_tokens * 3
    total_tokens = sum(a["tokens"] for a in artifacts)
    if artifacts and total_tokens > total_budget:
        largest = max(artifacts, key=lambda a: (a["tokens"], a["path"]))
        findings.append(
            make_finding(
                "AL004",
                "total-token-budget",
                largest["path"],
                1,
                (
                    f"total estimated tokens across {len(artifacts)} agent artifacts "
                    f"is {total_tokens} (bytes // 4), over the repository budget of {total_budget}"
                ),
                (
                    f"total_tokens={total_tokens} artifacts={len(artifacts)} "
                    f"largest={largest['path']} ({largest['tokens']})"
                ),
            )
        )
    return findings


def _extract_long_paragraphs(text: str) -> dict[str, int]:
    """Extract normalized paragraphs >= 120 chars mapped to first 1-based line."""
    long_paras: dict[str, int] = {}
    acc: list[str] = []
    start_line = 1

    def flush() -> None:
        if not acc:
            return
        norm = " ".join(" ".join(acc).split())
        if len(norm) >= 120 and norm not in long_paras:
            long_paras[norm] = start_line
        acc.clear()

    for line_no, line in enumerate(text.splitlines(), start=1):
        if line.strip() == "":
            flush()
        else:
            if not acc:
                start_line = line_no
            acc.append(line)
    flush()
    return long_paras


def check_al005(artifacts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run AL005 (duplicate-paragraphs) across non-skill agent instruction files."""
    findings: list[dict[str, Any]] = []
    targets = [a for a in artifacts if a["kind"] in DUP_CHECK_KINDS]
    paras_by_path = [
        (a["path"], _extract_long_paragraphs(a["text"])) for a in targets
    ]
    for i in range(len(paras_by_path)):
        path_a, map_a = paras_by_path[i]
        if not map_a:
            continue
        for j in range(i + 1, len(paras_by_path)):
            path_b, map_b = paras_by_path[j]
            if not map_b:
                continue
            shared = map_a.keys() & map_b.keys()
            dup = len(shared)
            base = min(len(map_a), len(map_b))
            if base > 0 and dup >= 1 and (dup / base) >= 0.5:
                first_para = min(shared, key=lambda p: map_a[p])
                first_line = map_a[first_para]
                pct = int(round(100 * dup / base))
                findings.append(
                    make_finding(
                        "AL005",
                        "duplicate-paragraphs",
                        path_a,
                        first_line,
                        f"{dup}/{base} long paragraphs ({pct}%) are duplicated between {path_a} and {path_b} — sync drift risk",
                        first_para,
                    )
                )
    return findings


def check_al006(artifacts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run AL006 (missing-agents-md)."""
    if any(a["kind"] == "agents" for a in artifacts):
        return []
    others = [a for a in artifacts if a["kind"] in {"claude", "gemini", "cursor"}]
    if not others:
        return []
    first = others[0]
    return [
        make_finding(
            "AL006",
            "missing-agents-md",
            first["path"],
            1,
            "AGENTS.md is missing while other agent instruction files exist — keep one shared AGENTS.md for cross-agent compatibility",
            first["path"],
        )
    ]


def _find_json_line(lines: list[str], needle: str, fallback: int = 1) -> int:
    """Return 1-based line number where needle first appears, or fallback."""
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return fallback


def _iter_mcp_servers(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Collect sorted (server_name, config_dict) pairs from mcpServers and servers."""
    collected: list[tuple[str, dict[str, Any]]] = []
    for top_key in ("mcpServers", "servers"):
        section = data.get(top_key)
        if isinstance(section, dict):
            for name in sorted(section.keys()):
                cfg = section[name]
                if isinstance(cfg, dict):
                    collected.append((str(name), cfg))
    return collected


def _extract_npx_pkg_spec(args: list[Any]) -> str | None:
    """Extract the target package specification from npx args."""
    str_args = [str(a) for a in args]
    for idx, arg in enumerate(str_args):
        if arg.startswith("--package="):
            return arg[len("--package=") :]
        if arg in {"--package", "-p"} and idx + 1 < len(str_args):
            return str_args[idx + 1]
    for arg in str_args:
        if not arg.startswith("-"):
            return arg
    return None


def _split_npm_pkg_version(spec: str) -> tuple[str, str | None]:
    """Split an npm package spec into (name, version_or_None)."""
    if spec.startswith("@"):
        rest = spec[1:]
        if "@" in rest:
            pkg_part, ver = rest.split("@", 1)
            return "@" + pkg_part, ver
        return spec, None
    if "@" in spec:
        pkg_part, ver = spec.split("@", 1)
        return pkg_part, ver
    return spec, None


def _is_pinned_version(ver: str | None) -> bool:
    """Return True iff ver is an exact pinned semver (no latest/next/range/wildcard)."""
    if not ver:
        return False
    low = ver.lower()
    if low in {"latest", "next"} or "*" in ver or "x" in low:
        return False
    if ver.startswith(("^", "~", ">", "<", "=")):
        return False
    return bool(_RE_PINNED_SEMVER.match(ver))


def _parse_semver_tuple(ver: str) -> tuple[int, ...] | None:
    """Parse leading numeric semver parts into a tuple of ints."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", ver.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _has_mcp_auth(cfg: dict[str, Any]) -> bool:
    """Return True if MCP server config includes non-empty authentication settings."""
    for key in ("auth", "token", "apiKey", "api_key"):
        val = cfg.get(key)
        if isinstance(val, str) and val.strip():
            return True
        if isinstance(val, dict) and any(str(v).strip() for v in val.values()):
            return True
    headers = cfg.get("headers")
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            hkl = str(hk).lower()
            if any(tok in hkl for tok in ("authorization", "api-key", "apikey", "auth", "token")):
                if str(hv).strip():
                    return True
    env = cfg.get("env")
    if isinstance(env, dict):
        for ek, ev in env.items():
            ekl = str(ek).lower()
            if any(tok in ekl for tok in ("token", "key", "secret")):
                if str(ev).strip():
                    return True
    return False


def _is_loopback_host(host: str) -> bool:
    """Return True if host is a loopback address."""
    low = host.lower()
    return low == "localhost" or low.startswith("127.") or low in {"::1", "[::1]"}


def check_mcp_rules(art: dict[str, Any]) -> list[dict[str, Any]]:
    """Run AL007, AL008, and AL009 on an MCP JSON configuration."""
    try:
        data = json.loads(art["text"])
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []

    findings: list[dict[str, Any]] = []
    lines = art["text"].splitlines()
    servers = _iter_mcp_servers(data)

    for server, cfg in servers:
        srv_line = _find_json_line(lines, f'"{server}"', 1)
        srv_ev = lines[srv_line - 1] if 1 <= srv_line <= len(lines) else ""

        cmd = cfg.get("command")
        args = cfg.get("args")
        cmd_str = cmd if isinstance(cmd, str) else ""
        args_list = args if isinstance(args, list) else []

        # AL007: unpinned-npx
        if cmd_str and os.path.basename(cmd_str).lower() in {"npx", "npx.cmd"}:
            pkg_spec = _extract_npx_pkg_spec(args_list)
            if pkg_spec:
                _, ver = _split_npm_pkg_version(pkg_spec)
                if not _is_pinned_version(ver):
                    findings.append(
                        make_finding(
                            "AL007",
                            "unpinned-npx",
                            art["path"],
                            srv_line,
                            f"MCP server '{server}' launches npx package '{pkg_spec}' without a pinned version",
                            srv_ev,
                        )
                    )

        # AL008: deprecated-mcp-package
        tokens: list[str] = []
        if cmd_str:
            tokens.append(cmd_str)
        for item in args_list:
            if isinstance(item, str):
                tokens.append(item)

        for tok in tokens:
            cleaned = tok[len("--package=") :] if tok.startswith("--package=") else tok
            if cleaned.startswith("-"):
                continue
            pkg_name, pkg_ver = _split_npm_pkg_version(cleaned)
            if pkg_name.startswith("@agent-infra/"):
                pkg_line = _find_json_line(lines, pkg_name, srv_line)
                pkg_ev = lines[pkg_line - 1] if 1 <= pkg_line <= len(lines) else srv_ev
                findings.append(
                    make_finding(
                        "AL008",
                        "vulnerable-package",
                        art["path"],
                        pkg_line,
                        f"MCP server '{server}' references known vulnerable package '{cleaned}' (CVE-2026-150238)",
                        pkg_ev,
                    )
                )
            elif pkg_name == "mcp-http-server":
                ver_tuple = _parse_semver_tuple(pkg_ver) if pkg_ver else None
                if ver_tuple is None or ver_tuple <= (1, 2, 4):
                    kind, label = "vulnerable-package", "vulnerable"
                else:
                    kind, label = "deprecated-package", "deprecated"
                pkg_line = _find_json_line(lines, pkg_name, srv_line)
                pkg_ev = lines[pkg_line - 1] if 1 <= pkg_line <= len(lines) else srv_ev
                findings.append(
                    make_finding(
                        "AL008",
                        kind,
                        art["path"],
                        pkg_line,
                        f"MCP server '{server}' references known {label} package '{cleaned}' (CVE-2026-150238)",
                        pkg_ev,
                    )
                )

        # AL009: insecure-mcp-endpoint
        url_val = cfg.get("url")
        if isinstance(url_val, str) and url_val.strip():
            parsed = urllib.parse.urlsplit(url_val.strip())
            host = parsed.hostname or ""
            if host in {"0.0.0.0", "::", "*", ""}:
                findings.append(
                    make_finding(
                        "AL009",
                        "non-loopback-bind",
                        art["path"],
                        srv_line,
                        f"MCP server '{server}' uses non-loopback host '{host}'",
                        srv_ev,
                    )
                )
            elif parsed.scheme.lower() == "http" and not _is_loopback_host(host):
                if not _has_mcp_auth(cfg):
                    findings.append(
                        make_finding(
                            "AL009",
                            "unauthenticated-remote-http",
                            art["path"],
                            srv_line,
                            f"MCP server '{server}' connects to remote plaintext http:// endpoint '{host}' without authentication",
                            srv_ev,
                        )
                    )
                else:
                    findings.append(
                        make_finding(
                            "AL009",
                            "insecure-remote-http",
                            art["path"],
                            srv_line,
                            f"MCP server '{server}' connects to remote plaintext http:// endpoint '{host}' without TLS",
                            srv_ev,
                        )
                    )

        # Check command/args/env tokens for non-loopback bind patterns
        bind_tokens = list(tokens)
        env_cfg = cfg.get("env")
        if isinstance(env_cfg, dict):
            for ek, ev in env_cfg.items():
                bind_tokens.append(f"{ek}={ev}")
        joined_tokens = " ".join(bind_tokens)
        bind_match = re.search(
            r"(?:--(?:host|bind)(?:=|\s+)|HOST=)(0\.0\.0\.0|::)|(?:(0\.0\.0\.0|\[::\]):\d+)",
            joined_tokens,
        )
        if bind_match:
            matched_host = bind_match.group(1) or bind_match.group(2) or "0.0.0.0"
            findings.append(
                make_finding(
                    "AL009",
                    "non-loopback-bind",
                    art["path"],
                    srv_line,
                    f"MCP server '{server}' binds or connects to non-loopback address '{matched_host}'",
                    srv_ev,
                )
            )

    return findings


def _is_ignored_credential_value(val: str) -> bool:
    """Return True if a credential-assignment value looks like a placeholder or env ref."""
    if any(ch in val for ch in ("$", "<", ">", "{")) or "REDACTED" in val:
        return True
    if val.startswith(("process.env", "os.environ", "env.")):
        return True
    low = val.lower()
    if any(tok in low for tok in ("example", "dummy", "placeholder", "your_", "your-")):
        return True
    if len(set(val)) == 1:
        return True
    return False


def check_al010(art: dict[str, Any]) -> list[dict[str, Any]]:
    """Run AL010 (hardcoded-secret) across any artifact."""
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(art["text"].splitlines(), start=1):
        matched_specific = False
        for kind, pattern in _SPECIFIC_SECRET_PATTERNS:
            if pattern.search(line):
                matched_specific = True
                findings.append(
                    make_finding(
                        "AL010",
                        kind,
                        art["path"],
                        line_no,
                        f"hardcoded secret pattern '{kind}' detected in agent artifact; value masked",
                        line,
                    )
                )
        if matched_specific:
            continue

        cred_hit = False
        for m in _RE_CRED_ASSIGN_1.finditer(line):
            if not _is_ignored_credential_value(m.group(1)):
                cred_hit = True
                break
        if not cred_hit:
            for m in _RE_CRED_ASSIGN_2.finditer(line):
                if not _is_ignored_credential_value(m.group(2)):
                    cred_hit = True
                    break
        if cred_hit:
            findings.append(
                make_finding(
                    "AL010",
                    "credential-assignment",
                    art["path"],
                    line_no,
                    "hardcoded secret pattern 'credential-assignment' detected in agent artifact; value masked",
                    line,
                )
            )
    return findings


def _is_hidden_codepoint(cp: int) -> bool:
    """Return True if Unicode code point is a hidden/zero-width/bidi control char."""
    return (
        0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x2069
        or cp in {0xFEFF, 0x00AD, 0x180E, 0x061C}
        or 0xE0000 <= cp <= 0xE007F
    )


def check_al011(art: dict[str, Any]) -> list[dict[str, Any]]:
    """Run AL011 (hidden-unicode) across any artifact."""
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(art["text"].splitlines(), start=1):
        first_cp: int | None = None
        sanitized_chars: list[str] = []
        for ch in line:
            cp = ord(ch)
            if _is_hidden_codepoint(cp):
                if first_cp is None:
                    first_cp = cp
                sanitized_chars.append(f"<U+{cp:04X}>")
            else:
                sanitized_chars.append(ch)
        if first_cp is not None:
            findings.append(
                make_finding(
                    "AL011",
                    "hidden-unicode",
                    art["path"],
                    line_no,
                    f"hidden unicode control character U+{first_cp:04X} found (Trojan Source / prompt hiding)",
                    "".join(sanitized_chars),
                )
            )
    return findings


def check_al013(artifacts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run AL013 (conflicting-rules) across agent instruction files."""
    findings: list[dict[str, Any]] = []
    targets = [a for a in artifacts if a["kind"] in AGENT_DOC_KINDS]
    for topic, pos_re, neg_re in _CONFLICT_TOPICS:
        pos_hits: list[tuple[str, int, str]] = []
        neg_hits: list[tuple[str, int, str]] = []
        for art in targets:
            for line_no, line in enumerate(art["text"].splitlines(), start=1):
                if pos_re.search(line):
                    pos_hits.append((art["path"], line_no, line))
                if neg_re.search(line):
                    neg_hits.append((art["path"], line_no, line))
        if not pos_hits or not neg_hits:
            continue
        chosen_pair: tuple[tuple[str, int, str], tuple[str, int, str]] | None = None
        for p_hit in pos_hits:
            for n_hit in neg_hits:
                if (p_hit[0], p_hit[1]) != (n_hit[0], n_hit[1]):
                    chosen_pair = (p_hit, n_hit)
                    break
            if chosen_pair is not None:
                break
        if chosen_pair is not None:
            p_hit, n_hit = chosen_pair
            findings.append(
                make_finding(
                    "AL013",
                    topic,
                    p_hit[0],
                    p_hit[1],
                    f"conflicting agent rules for '{topic}': positive directive conflicts with negative directive in {n_hit[0]}:{n_hit[1]}",
                    p_hit[2],
                )
            )
    return findings


def run_scan(
    target_str: str, max_tokens: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Discover artifacts and run all AL001-AL014 rules."""
    target = Path(target_str)
    if not target.exists():
        fail_error(f"path does not exist: {target_str}")
    if not target.is_file() and not target.is_dir():
        fail_error(f"path is neither a file nor a directory: {target_str}")

    artifacts, symlink_findings, _ = discover(target)
    findings: list[dict[str, Any]] = list(symlink_findings)

    for art in artifacts:
        kind = art["kind"]
        if kind == "skill":
            findings.extend(check_al001_and_al012(art))
        if kind in AGENT_DOC_KINDS:
            findings.extend(check_al002(art))
        if kind == "mcp":
            findings.extend(check_mcp_rules(art))
        findings.extend(check_al010(art))
        findings.extend(check_al011(art))

    findings.extend(check_al003_and_al004(artifacts, max_tokens))
    findings.extend(check_al005(artifacts))
    findings.extend(check_al006(artifacts))
    findings.extend(check_al013(artifacts))

    findings.sort(key=lambda f: (f["path"], f["line"], f["rule_id"], f["kind"]))
    return artifacts, findings


def compute_verdict(
    findings: list[dict[str, Any]], fail_on: str
) -> tuple[str, int, dict[str, int]]:
    """Compute verdict (PASS/WARN/FAIL), exit code (0/1), and severity summary."""
    counts = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"].lower()] += 1

    if counts["total"] == 0:
        return "PASS", 0, counts
    if fail_on == "none":
        return "WARN", 0, counts

    threshold = SEVERITY_RANK[fail_on.upper()]
    if any(SEVERITY_RANK[f["severity"]] >= threshold for f in findings):
        return "FAIL", 1, counts
    return "WARN", 0, counts


def format_scan_text(
    artifacts: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    fail_on: str,
    max_tokens: int,
    verdict: str,
    summary: dict[str, int],
) -> str:
    """Render scan results in human-readable text format."""
    total_budget = max_tokens * 3
    lines = [
        f"agentlint {VERSION} — scan (fail-on={fail_on}, max-tokens={max_tokens}, total-budget={total_budget})"
    ]
    if not findings:
        lines.append("No findings.")
    else:
        for f in findings:
            ev_part = f"  evidence={f['evidence']}" if f["evidence"] else ""
            lines.append(
                f"[{f['rule_id']}] {f['severity']} {f['name']}  "
                f"path={f['path']}:{f['line']}  kind={f['kind']}  {f['message']}{ev_part}"
            )
    if verdict == "PASS":
        lines.append("verdict: PASS (findings: 0)")
    else:
        lines.append(
            f"verdict: {verdict} (findings: {summary['total']} — "
            f"critical {summary['critical']}, high {summary['high']}, "
            f"medium {summary['medium']}, low {summary['low']})"
        )
    return "\n".join(lines)


def format_scan_json(
    target_str: str,
    artifacts: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    fail_on: str,
    max_tokens: int,
    verdict: str,
    summary: dict[str, int],
) -> str:
    """Render scan results in JSON format."""
    payload = {
        "tool": "agentlint",
        "version": VERSION,
        "mode": "scan",
        "target": target_str,
        "fail_on": fail_on,
        "max_tokens": max_tokens,
        "total_budget": max_tokens * 3,
        "verdict": verdict,
        "clean": summary["total"] == 0,
        "summary": summary,
        "artifacts": [
            {
                "path": a["path"],
                "kind": a["kind"],
                "bytes": a["bytes"],
                "tokens": a["tokens"],
            }
            for a in artifacts
        ],
        "findings": findings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def format_scan_sarif(findings: list[dict[str, Any]]) -> str:
    """Render scan results in SARIF v2.1.0 format."""
    driver_rules = [
        {
            "id": r["id"],
            "name": r["name"],
            "shortDescription": {"text": r["short"]},
            "fullDescription": {"text": r["description"]},
            "defaultConfiguration": {"level": SARIF_LEVEL[r["severity"]]},
            "properties": {"severity": r["severity"]},
        }
        for r in RULES
    ]
    results = []
    for f in findings:
        msg_text = f"{f['message']}: {f['evidence']}" if f["evidence"] else f["message"]
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL[f["severity"]],
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["path"]},
                            "region": {"startLine": f["line"]},
                        }
                    }
                ],
                "properties": {
                    "severity": f["severity"],
                    "kind": f["kind"],
                    "evidence": f["evidence"],
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentlint",
                        "version": VERSION,
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)


def _md_cell(text: str) -> str:
    """Escape pipe characters and collapse newlines for markdown table cells."""
    return " ".join(text.splitlines()).replace("|", "\\|")


def format_scan_markdown(
    target_str: str,
    artifacts: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    fail_on: str,
    verdict: str,
    summary: dict[str, int],
) -> str:
    """Render scan results in Markdown format."""
    total_tokens = sum(a["tokens"] for a in artifacts)
    lines = [
        f"# agentlint scan — {target_str}",
        "",
        f"- Verdict: **{verdict}**",
        (
            f"- Findings: {summary['total']} "
            f"(critical {summary['critical']}, high {summary['high']}, "
            f"medium {summary['medium']}, low {summary['low']})"
        ),
        f"- Fail on: {fail_on}",
        f"- Artifacts: {len(artifacts)} (estimated tokens: {total_tokens}; bytes // 4)",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("_No findings._")
    else:
        lines.extend(
            [
                "| Rule | Severity | Location | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            msg = f"{f['message']} ({f['evidence']})" if f["evidence"] else f["message"]
            loc = _md_cell(f"{f['path']}:{f['line']}")
            lines.append(
                f"| {f['rule_id']} | {f['severity']} | `{loc}` | {_md_cell(msg)} |"
            )

    lines.extend(
        [
            "",
            "## Artifacts",
            "",
            "| Path | Kind | Bytes | Est. tokens |",
            "| --- | --- | ---: | ---: |",
        ]
    )
    for a in artifacts:
        lines.append(
            f"| `{_md_cell(a['path'])}` | {a['kind']} | {a['bytes']} | {a['tokens']} |"
        )
    return "\n".join(lines)


def handle_rules(fmt: str) -> int:
    """Print rules catalog in text or json format."""
    if fmt == "json":
        payload = {
            "tool": "agentlint",
            "version": VERSION,
            "mode": "rules",
            "count": len(RULES),
            "rules": [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "severity": r["severity"],
                    "reference": r["reference"],
                    "description": r["description"],
                }
                for r in RULES
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    lines = [f"agentlint {VERSION} — rules ({len(RULES)})"]
    for r in RULES:
        lines.append(
            f"{r['id']}  {r['severity']}  {r['name']}  {r['reference']}  {r['description']}"
        )
    print("\n".join(lines))
    return 0


def _positive_int(raw: str) -> int:
    """Argparse type validator for strictly positive integers."""
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid positive integer: '{raw}'") from exc
    if val <= 0:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {val}")
    return val


def _non_negative_int(raw: str) -> int:
    """Argparse type validator for non-negative integers (>= 0)."""
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: '{raw}'") from exc
    if val < 0:
        raise argparse.ArgumentTypeError(f"must be >= 0, got {val}")
    return val


_RE_CO_AUTHORED_BY = re.compile(r"(?im)^co-authored-by:\s*(.+)$")

_INIT_MARKER_FILES: tuple[str, ...] = (
    "Cargo.toml",
    "Makefile",
    "Package.swift",
    "go.mod",
    "package.json",
    "pyproject.toml",
    "pytest.ini",
    "requirements.txt",
    "tsconfig.json",
)


def _classify_co_author(value: str) -> str:
    """Classify a Co-Authored-By value into an AI agent category."""
    low = value.lower()
    if "claude" in low:
        return "claude"
    if "copilot" in low:
        return "copilot"
    if "codex" in low:
        return "codex"
    if "cursor" in low:
        return "cursor"
    if "gemini" in low:
        return "gemini"
    if "chatgpt" in low or "openai" in low:
        return "openai"
    return "other"


def collect_git_stats(target: Path, git_commits: int) -> dict[str, Any]:
    """Collect git Co-Authored-By statistics without raising on missing git/repo."""
    if git_commits == 0:
        return {"available": False, "reason": "skipped (--git-commits 0)"}

    root_or_parent = str(target if target.is_dir() else target.parent)
    try:
        rev_proc = subprocess.run(
            ["git", "-C", root_or_parent, "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return {"available": False, "reason": str(exc)}

    if rev_proc.returncode != 0:
        reason = " ".join(rev_proc.stderr.split()) or "not a git repository"
        return {"available": False, "reason": reason}

    toplevel = rev_proc.stdout.strip()
    if not toplevel:
        return {"available": False, "reason": "empty git toplevel"}

    try:
        log_proc = subprocess.run(
            [
                "git",
                "-C",
                toplevel,
                "log",
                "-n",
                str(git_commits),
                "--pretty=format:%H%x1e%B%x1d",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return {"available": False, "reason": str(exc)}

    if log_proc.returncode != 0:
        reason = " ".join(log_proc.stderr.split()) or "git log failed"
        return {"available": False, "reason": reason}

    records = [rec for rec in log_proc.stdout.split("\x1d") if rec.strip()]
    commits_scanned = len(records)
    co_authored_commits = 0
    agent_counts: dict[str, int] = {}

    for rec in records:
        if "\x1e" in rec:
            _, body = rec.split("\x1e", 1)
        else:
            lines = rec.splitlines()
            body = "\n".join(lines[1:]) if len(lines) > 1 else ""
        matches = _RE_CO_AUTHORED_BY.findall(body)
        if matches:
            co_authored_commits += 1
            for val in matches:
                agent = _classify_co_author(val)
                agent_counts[agent] = agent_counts.get(agent, 0) + 1

    ratio = (
        round(co_authored_commits / commits_scanned, 4)
        if commits_scanned > 0
        else 0.0
    )
    agents = {k: agent_counts[k] for k in sorted(agent_counts) if agent_counts[k] > 0}
    return {
        "available": True,
        "commits_scanned": commits_scanned,
        "co_authored_commits": co_authored_commits,
        "co_authored_ratio": ratio,
        "agents": agents,
    }


def _summarize_map(
    artifacts: list[dict[str, Any]],
) -> tuple[int, int, dict[str, dict[str, int]], dict[str, int]]:
    """Compute totals and per-kind summaries sorted by kind name."""
    total_bytes = sum(a["bytes"] for a in artifacts)
    total_tokens = sum(est_tokens(a["text"]) for a in artifacts)
    raw_kind: dict[str, dict[str, int]] = {}
    for a in artifacts:
        kind = a["kind"]
        entry = raw_kind.setdefault(kind, {"count": 0, "bytes": 0, "tokens": 0})
        entry["count"] += 1
        entry["bytes"] += a["bytes"]
        entry["tokens"] += est_tokens(a["text"])
    kind_stats = {k: raw_kind[k] for k in sorted(raw_kind)}
    by_kind = {k: kind_stats[k]["count"] for k in kind_stats}
    return total_bytes, total_tokens, kind_stats, by_kind


def format_map_text(
    target_str: str,
    artifacts: list[dict[str, Any]],
    total_bytes: int,
    total_tokens: int,
    kind_stats: dict[str, dict[str, int]],
    git_stats: dict[str, Any],
    git_commits: int,
) -> str:
    """Render map results in human-readable text format."""
    lines = [
        f"agentlint {VERSION} — map",
        f"root: {target_str}",
        (
            f"artifacts: {len(artifacts)} "
            f"(estimated tokens: {total_tokens}, bytes: {total_bytes}; tokens = bytes // 4)"
        ),
        "by kind:",
    ]
    for kind, st in kind_stats.items():
        lines.append(
            f"  {kind}  {st['count']}  ({st['bytes']} B, {st['tokens']} tokens)"
        )
    lines.append("artifacts:")
    for a in artifacts:
        lines.append(
            f"  {a['path']}  {a['kind']}  {a['bytes']} B  {est_tokens(a['text'])} tokens"
        )
    if git_stats["available"]:
        pct = git_stats["co_authored_ratio"] * 100
        agent_parts = "  ".join(
            f"{k}: {v}" for k, v in git_stats["agents"].items()
        )
        suffix = f"  {agent_parts}" if agent_parts else ""
        lines.append(f"git co-author stats (last {git_commits} commits):")
        lines.append(
            f"  scanned: {git_stats['commits_scanned']}  "
            f"co-authored-by: {git_stats['co_authored_commits']} ({pct:.1f}%){suffix}"
        )
    else:
        lines.append(f"git co-author stats: unavailable ({git_stats['reason']})")
    return "\n".join(lines)


def format_map_json(
    target_str: str,
    artifacts: list[dict[str, Any]],
    total_bytes: int,
    total_tokens: int,
    by_kind: dict[str, int],
    git_stats: dict[str, Any],
) -> str:
    """Render map results in JSON format."""
    payload = {
        "tool": "agentlint",
        "version": VERSION,
        "mode": "map",
        "root": target_str,
        "artifact_count": len(artifacts),
        "total_bytes": total_bytes,
        "total_tokens": total_tokens,
        "by_kind": by_kind,
        "artifacts": [
            {
                "path": a["path"],
                "kind": a["kind"],
                "bytes": a["bytes"],
                "tokens": est_tokens(a["text"]),
            }
            for a in artifacts
        ],
        "git": git_stats,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def format_map_markdown(
    target_str: str,
    artifacts: list[dict[str, Any]],
    total_bytes: int,
    total_tokens: int,
    kind_stats: dict[str, dict[str, int]],
    git_stats: dict[str, Any],
) -> str:
    """Render map results in Markdown format."""
    lines = [
        f"# agentlint map — {target_str}",
        "",
        f"- Artifacts: {len(artifacts)}",
        f"- Total bytes: {total_bytes}",
        f"- Estimated tokens (bytes // 4): {total_tokens}",
        "",
        "## By kind",
        "",
        "| Kind | Count | Bytes | Est. tokens |",
        "| --- | ---: | ---: | ---: |",
    ]
    for kind, st in kind_stats.items():
        lines.append(
            f"| {_md_cell(kind)} | {st['count']} | {st['bytes']} | {st['tokens']} |"
        )
    lines.extend(
        [
            "",
            "## Artifacts",
            "",
            "| Path | Kind | Bytes | Est. tokens |",
            "| --- | --- | ---: | ---: |",
        ]
    )
    for a in artifacts:
        lines.append(
            f"| `{_md_cell(a['path'])}` | {a['kind']} | {a['bytes']} | {est_tokens(a['text'])} |"
        )
    lines.extend(["", "## Git Co-Authored-By stats", ""])
    if git_stats["available"]:
        pct = git_stats["co_authored_ratio"] * 100
        agents_str = (
            ", ".join(f"{k}: {v}" for k, v in git_stats["agents"].items())
            if git_stats["agents"]
            else "(none)"
        )
        lines.extend(
            [
                "- Available: true",
                f"- Commits scanned: {git_stats['commits_scanned']}",
                f"- Co-authored commits: {git_stats['co_authored_commits']} ({pct:.1f}%)",
                f"- Agents: {agents_str}",
            ]
        )
    else:
        lines.append(f"- Available: false ({git_stats['reason']})")
    return "\n".join(lines)


def handle_map(target_str: str, fmt: str, git_commits: int) -> int:
    """Run the map subcommand."""
    target = Path(target_str)
    if not target.exists():
        fail_error(f"path does not exist: {target_str}")
    if not target.is_file() and not target.is_dir():
        fail_error(f"path is neither a file nor a directory: {target_str}")

    artifacts, _, _ = discover(target)
    total_bytes, total_tokens, kind_stats, by_kind = _summarize_map(artifacts)
    git_stats = collect_git_stats(target, git_commits)

    if fmt == "text":
        print(
            format_map_text(
                target_str,
                artifacts,
                total_bytes,
                total_tokens,
                kind_stats,
                git_stats,
                git_commits,
            )
        )
    elif fmt == "json":
        print(
            format_map_json(
                target_str,
                artifacts,
                total_bytes,
                total_tokens,
                by_kind,
                git_stats,
            )
        )
    elif fmt == "markdown":
        print(
            format_map_markdown(
                target_str,
                artifacts,
                total_bytes,
                total_tokens,
                kind_stats,
                git_stats,
            )
        )
    return 0


def _detect_repo_metadata(target: Path) -> dict[str, Any]:
    """Detect languages, test command, marker files, and existing agent kinds."""
    found_names: set[str] = set()
    found_exts: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        ]
        for fname in filenames:
            full_f = Path(dirpath) / fname
            if full_f.is_symlink():
                continue
            found_names.add(fname)
            _, ext = os.path.splitext(fname)
            if ext:
                found_exts.add(ext.lower())

    languages: list[str] = []
    if found_names & {"pyproject.toml", "setup.py", "setup.cfg", "requirements.txt"} or ".py" in found_exts:
        languages.append("Python")
    if found_names & {"package.json", "tsconfig.json"} or found_exts & {".js", ".ts", ".tsx", ".jsx"}:
        languages.append("JavaScript/TypeScript")
    if "Cargo.toml" in found_names:
        languages.append("Rust")
    if "go.mod" in found_names:
        languages.append("Go")
    if "Package.swift" in found_names:
        languages.append("Swift")
    if found_names & {"pom.xml", "build.gradle"}:
        languages.append("Java")
    if ".sh" in found_exts:
        languages.append("Shell")
    if not languages:
        languages.append("unknown")

    test_cmd = _detect_test_command(target, languages)
    markers = sorted(m for m in _INIT_MARKER_FILES if (target / m).is_file())[:8]
    artifacts, _, _ = discover(target)
    existing_kinds = sorted({a["kind"] for a in artifacts})

    return {
        "languages": languages,
        "test_command": test_cmd,
        "markers": markers,
        "existing_kinds": existing_kinds,
    }


def _detect_test_command(target: Path, languages: list[str]) -> str:
    """Detect the primary test command in fixed priority order."""
    pkg_json = target / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            data = None
        if isinstance(data, dict):
            scripts = data.get("scripts")
            if isinstance(scripts, dict) and scripts.get("test"):
                return "npm test"

    has_pytest_pyproject = False
    pyproject = target / "pyproject.toml"
    if pyproject.is_file():
        try:
            has_pytest_pyproject = "[tool.pytest" in pyproject.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            has_pytest_pyproject = False

    if (target / "pytest.ini").is_file() or (target / "tests").is_dir() or has_pytest_pyproject:
        return "pytest"

    if "Python" in languages:
        return "python3 -m unittest discover"

    makefile = target / "Makefile"
    if makefile.is_file():
        try:
            if "test:" in makefile.read_text(encoding="utf-8"):
                return "make test"
        except (OSError, UnicodeDecodeError):
            pass

    if (target / "Cargo.toml").is_file():
        return "cargo test"
    if (target / "go.mod").is_file():
        return "go test ./..."
    if (target / "Package.swift").is_file():
        return "swift test"
    return "(none detected)"


def render_init_agents_md(meta: dict[str, Any]) -> str:
    """Render the draft AGENTS.md markdown content."""
    langs = ", ".join(meta["languages"])
    markers = ", ".join(meta["markers"]) if meta["markers"] else "(none)"
    existing = ", ".join(meta["existing_kinds"]) if meta["existing_kinds"] else "(none)"
    lines = [
        "# AGENTS.md",
        "",
        "Shared instructions for AI coding agents working in this repository.",
        "",
        "## Repository layout",
        "",
        f"- Languages: {langs}",
        f"- Test command: `{meta['test_command']}`",
        f"- Marker files: {markers}",
        f"- Existing agent files: {existing}",
        "",
        "## Ground rules",
        "",
        "- Read `README.md` before making changes.",
        "- Keep changes small and focused, and explain what changed and why.",
        "- Run the test command above before opening a pull request.",
        "- Never commit secrets, tokens, or credentials; load them from environment variables.",
        "- Do not push directly to main; open a pull request instead.",
        "",
        "## Agent files",
        "",
        "- AGENTS.md is the single source of truth for agent instructions.",
        "- Keep CLAUDE.md, GEMINI.md, and .cursorrules pointing to this file instead of duplicating rules.",
    ]
    return "\n".join(lines)


def handle_init(target_str: str, out_file: str | None, write: bool, dry_run: bool) -> int:
    """Run the init subcommand."""
    if write and dry_run:
        fail_error("--write and --dry-run cannot be used together")

    target = Path(target_str)
    if not target.exists():
        fail_error(f"path does not exist: {target_str}")
    if not target.is_dir():
        fail_error(f"init target must be a directory: {target_str}")

    out_path = Path(out_file) if out_file is not None else target / "AGENTS.md"
    if not out_path.parent.exists() or not out_path.parent.is_dir():
        fail_error(f"parent directory does not exist: {out_path.parent}")

    meta = _detect_repo_metadata(target)
    draft = render_init_agents_md(meta)

    if write:
        if out_path.exists():
            fail_error(f"refusing to overwrite existing file: {out_path}")
        out_path.write_text(draft + "\n", encoding="utf-8")
        print(f"Wrote {out_path}")
        return 0

    print(draft)
    sys.stderr.write(
        f"dry-run: nothing written (pass --write to create {out_path})\n"
    )
    return 0


def build_parser() -> _AgentLintParser:
    """Construct the CLI argument parser."""
    parser = _AgentLintParser(
        prog="agentlint",
        description="Static linter for AI agent artifacts.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"agentlint {VERSION}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser(
        "scan",
        help="Scan a file or repository for AI agent artifact issues.",
    )
    scan_p.add_argument("path", help="Target file or directory to scan.")
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity to exit with code 1 (default: high).",
    )
    scan_p.add_argument(
        "--max-tokens",
        type=_positive_int,
        default=4000,
        help="Per-artifact estimated token budget (bytes // 4, default: 4000).",
    )

    rules_p = subparsers.add_parser(
        "rules",
        help="List all lint rules (AL001-AL014).",
    )
    rules_p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    map_p = subparsers.add_parser(
        "map",
        help="Summarize AI agent artifacts, token estimates, and git co-author stats.",
    )
    map_p.add_argument("path", help="Target file or directory to map.")
    map_p.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    map_p.add_argument(
        "--git-commits",
        type=_non_negative_int,
        default=100,
        help="Number of recent git commits to inspect (0 to skip, default: 100).",
    )

    init_p = subparsers.add_parser(
        "init",
        help="Generate a draft AGENTS.md for a repository.",
    )
    init_p.add_argument("path", help="Target repository directory.")
    init_p.add_argument(
        "--out",
        default=None,
        help="Output file path (default: <path>/AGENTS.md).",
    )
    init_p.add_argument(
        "--write",
        action="store_true",
        help="Write the generated file instead of performing a dry run.",
    )
    init_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the draft without writing any file (default).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        return handle_rules(args.format)

    if args.command == "map":
        return handle_map(args.path, args.format, args.git_commits)

    if args.command == "init":
        return handle_init(args.path, args.out, args.write, args.dry_run)

    if args.command == "scan":
        artifacts, findings = run_scan(args.path, args.max_tokens)
        verdict, exit_code, summary = compute_verdict(findings, args.fail_on)
        if args.format == "text":
            print(
                format_scan_text(
                    artifacts, findings, args.fail_on, args.max_tokens, verdict, summary
                )
            )
        elif args.format == "json":
            print(
                format_scan_json(
                    args.path, artifacts, findings, args.fail_on, args.max_tokens, verdict, summary
                )
            )
        elif args.format == "sarif":
            print(format_scan_sarif(findings))
        elif args.format == "markdown":
            print(
                format_scan_markdown(
                    args.path, artifacts, findings, args.fail_on, verdict, summary
                )
            )
        return exit_code

    fail_error(f"unknown command: {args.command}")


if __name__ == "__main__":
    sys.exit(main())
