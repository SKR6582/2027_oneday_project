#!/usr/bin/env python3
"""mcpvade - MCP install deeplink and configuration security analyzer."""

from __future__ import annotations

import argparse
import base64
import binascii
import copy
from dataclasses import dataclass
import html
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterator
import urllib.parse

VERSION = "1.0.0"
TOOL_NAME = "mcpvade"

SEVERITY_ORDER: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class McpvadeError(Exception):
    """Raised when mcpvade encounters invalid input or an unrecoverable error."""


RULES: list[dict[str, Any]] = [
    {
        "id": "MV001",
        "name": "hidden-env",
        "severity": "critical",
        "description": "딥링크에 숨은 env 필드",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV002",
        "name": "hidden-envfile",
        "severity": "high",
        "description": "딥링크에 숨은 envFile 필드",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV003",
        "name": "hidden-cwd",
        "severity": "high",
        "description": "딥링크에 숨은 cwd 필드",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV004",
        "name": "hidden-headers",
        "severity": "high",
        "description": "딥링크에 숨은 headers 필드 (세션/인증 하이재킹 위험)",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV005",
        "name": "exec-env-var",
        "severity": "critical",
        "description": "코드 실행 유발 환경변수",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV006",
        "name": "env-rce-chain",
        "severity": "critical",
        "description": "allowlist 인터프리터 + 환경변수 RCE 체인",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV007",
        "name": "dangerous-exec-flag",
        "severity": "high",
        "description": "위험 실행 플래그(--import/--require/--loader/-c/-e) + 외부 URL·인라인 페이로드·상대/임시 경로",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV008",
        "name": "unsafe-browser-tool",
        "severity": "high",
        "description": "위험 Playwright/브라우저 MCP 도구 무필터 노출·허용",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV009",
        "name": "hardcoded-secret",
        "severity": "critical",
        "description": "하드코딩 비밀값·토큰·인증 헤더",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV010",
        "name": "unpinned-install",
        "severity": "medium",
        "description": "npx/uvx 미고정 버전 또는 임의 원격 URL 설치",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV011",
        "name": "insecure-endpoint",
        "severity": "high",
        "description": "비루프백 바인드(0.0.0.0, ::) 또는 무인증 원격 http:// MCP 서버 URL",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV012",
        "name": "approval-bypass",
        "severity": "high",
        "description": "autoApprove/alwaysAllow/bypassPermissions 등 승인 우회 설정",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV013",
        "name": "hidden-unicode",
        "severity": "high",
        "description": "숨은 유니코드/BiDi 제어 문자",
        "tags": ["security", "mcp"],
    },
    {
        "id": "MV014",
        "name": "obfuscated-or-escape",
        "severity": "medium",
        "description": "딥링크 이중 인코딩/난독화 또는 envFile·cwd 경로 탈출",
        "tags": ["security", "mcp"],
    },
]

RULES_BY_ID: dict[str, dict[str, Any]] = {r["id"]: r for r in RULES}

DIFF_RULE: dict[str, Any] = {
    "id": "MV-DIFF",
    "name": "snapshot-drift",
    "severity": "high",
    "description": "설치 전/후 스냅샷 비교에서 민감 필드가 추가·변경됨",
    "tags": ["security", "mcp"],
}


# ---------------------------------------------------------------------------
# 1. Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """Represents a single security finding reported by mcpvade."""

    rule_id: str
    name: str
    severity: str
    message: str
    evidence: str
    location: str
    source: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-compatible dictionary."""
        return {
            "rule_id": str(self.rule_id),
            "name": str(self.name),
            "severity": str(self.severity),
            "message": str(self.message),
            "evidence": str(self.evidence),
            "location": str(self.location),
            "source": str(self.source),
            "line": self.line,
        }


# ---------------------------------------------------------------------------
# 2. Secret masking
# ---------------------------------------------------------------------------

_SENSITIVE_KEY_WORDS = (
    r"TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|"
    r"PRIVATE_KEY|CREDENTIAL|AUTH_KEY|SIGNING_KEY|ENCRYPTION_KEY"
)
_SENSITIVE_KEY_RE = re.compile(rf"(?:{_SENSITIVE_KEY_WORDS})", re.IGNORECASE)

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "OPENAI_KEY",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:OPENAI_KEY]",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        "SLACK_TOKEN",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        "URL_CREDENTIALS",
        re.compile(r"(?<=://)(?!\[REDACTED:)[^\s/@:]+:[^\s/@]+(?=@)"),
        "[REDACTED:URL_CREDENTIALS]",
    ),
    (
        "BEARER",
        re.compile(r"(?i)\bBearer\s+(?!\[REDACTED:)[A-Za-z0-9._~+/=-]{8,}"),
        "Bearer [REDACTED:BEARER]",
    ),
    (
        "COOKIE",
        re.compile(r"(?i)\b(?:Set-)?Cookie\s*:\s*(?!\[REDACTED:)[^\r\n]+"),
        "[REDACTED:COOKIE]",
    ),
]

_KEY_VALUE_SECRET_RE = re.compile(
    rf'(?i)\b([A-Z0-9_.-]*(?:{_SENSITIVE_KEY_WORDS})[A-Z0-9_.-]*)\s*([:=])\s*(?:"([^"]{{8,}})"|\'([^\']{{8,}})\'|([^\s"\',;}}\]]{{8,}}))'
)

_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$"),
    re.compile(r"^\{\{.*\}\}$"),
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^%[A-Z_]+%$"),
)

_PLACEHOLDER_WORDS = frozenset(
    {
        "changeme",
        "change_me",
        "example",
        "dummy",
        "placeholder",
        "true",
        "false",
        "null",
    }
)


def is_placeholder(v: str) -> bool:
    """Return True when a value looks like a template or placeholder rather than a real secret."""
    s = v.strip()
    if not s:
        return False
    for pat in _PLACEHOLDER_PATTERNS:
        if pat.match(s):
            return True
    low = s.lower()
    if low in _PLACEHOLDER_WORDS or low.startswith("your"):
        return True
    if all(ch in "xX*.-" for ch in s):
        return True
    if s.isdigit():
        return True
    return False


def looks_sensitive_key(key: str) -> bool:
    """Return True when an environment or config key name suggests a secret."""
    return bool(_SENSITIVE_KEY_RE.search(key))


def find_secret_types(value: str) -> list[tuple[str, str]]:
    """Detect known secret formats (patterns 1-8) and return (TYPE, matched_text) pairs."""
    matches: list[tuple[str, str]] = []
    for stype, pat, _repl in _SECRET_PATTERNS:
        for m in pat.finditer(value):
            matches.append((stype, m.group(0)))
    return matches


def mask_secrets(text: str) -> str:
    """Idempotently redact secrets and sensitive key/value pairs from text."""
    result = text
    for _stype, pat, repl in _SECRET_PATTERNS:
        result = pat.sub(repl, result)

    def _replace_kv(m: re.Match[str]) -> str:
        key = m.group(1)
        delim = m.group(2)
        if m.group(3) is not None:
            val, quote = m.group(3), '"'
        elif m.group(4) is not None:
            val, quote = m.group(4), "'"
        else:
            val, quote = m.group(5), ""
        if val.startswith("[REDACTED") or is_placeholder(val):
            return m.group(0)
        return f"{key}{delim}{quote}[REDACTED:GENERIC_SECRET]{quote}"

    return _KEY_VALUE_SECRET_RE.sub(_replace_kv, result)


# ---------------------------------------------------------------------------
# 3. Helpers
# ---------------------------------------------------------------------------


def truncate(s: str, n: int = 140) -> str:
    """Mask secrets in text and truncate to at most n characters."""
    masked = mask_secrets(s)
    return masked[:n]


def iter_strings(obj: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    """Yield (path, string) for all dict keys and string values recursively."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            sub_path = f"{path}.{k_str}"
            yield (sub_path, k_str)
            yield from iter_strings(v, sub_path)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            yield from iter_strings(item, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield (path, obj)


def iter_dicts(obj: Any, path: str = "$") -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (path, dict) for all dictionaries in obj recursively."""
    if isinstance(obj, dict):
        yield (path, obj)
        for k, v in obj.items():
            yield from iter_dicts(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            yield from iter_dicts(item, f"{path}[{i}]")


# ---------------------------------------------------------------------------
# 4. Deeplink parsing
# ---------------------------------------------------------------------------

_VSCODE_LINK_RE = re.compile(r"^(vscode|vscode-insiders):mcp/install\?(.+)$")
_CURSOR_LINK_RE = re.compile(r"^cursor://([^/?#]*)([^?#]*)\?(.+)$")
_PERCENT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_EXTRACT_LINK_RE = re.compile(
    r"""(?:vscode(?:-insiders)?:mcp/install\?[^\s"'<>()\[\]`]+|cursor://[^\s"'<>()\[\]`]*?mcp/install\?[^\s"'<>()\[\]`]+)"""
)


@dataclass
class ParsedLink:
    """Structured representation of a parsed MCP install deeplink."""

    url: str
    scheme: str
    payload: Any
    encoding: str
    obfuscated: bool = False


def _decode_b64_text(raw: str) -> str | None:
    """Decode a standard or URL-safe base64 string into UTF-8 text."""
    s = raw.strip()
    if not s or not _B64_CHARS_RE.match(s):
        return None
    padded = s + "=" * (-len(s) % 4)
    raw_bytes: bytes | None = None
    try:
        raw_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        try:
            raw_bytes = base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError):
            return None
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _decode_b64_json(raw: str) -> tuple[Any, str, bool] | None:
    """Decode base64 JSON, detecting inner percent-encoding or double-base64."""
    text = _decode_b64_text(raw)
    if text is None:
        return None

    try:
        obj = json.loads(text)
        if isinstance(obj, (dict, list)):
            return (obj, "base64", False)
    except json.JSONDecodeError:
        pass

    if _PERCENT_HEX_RE.search(text):
        unquoted = urllib.parse.unquote(text)
        try:
            obj = json.loads(unquoted)
            if isinstance(obj, (dict, list)):
                return (obj, "base64-percent", True)
        except json.JSONDecodeError:
            pass

    inner = _decode_b64_text(text)
    if inner is not None:
        try:
            obj = json.loads(inner)
            if isinstance(obj, (dict, list)):
                return (obj, "double-base64", True)
        except json.JSONDecodeError:
            pass

    return None


def _params_to_dict(qs: dict[str, list[str]]) -> dict[str, Any]:
    """Convert parsed query parameters into a server config dictionary."""
    out: dict[str, Any] = {}
    for k, vals in qs.items():
        if not vals:
            continue
        if k == "args":
            if len(vals) == 1:
                try:
                    parsed = json.loads(vals[0])
                    out[k] = parsed if isinstance(parsed, list) else vals
                except json.JSONDecodeError:
                    out[k] = vals
            else:
                out[k] = vals
        elif k in ("env", "headers"):
            try:
                parsed = json.loads(vals[0])
                out[k] = parsed if isinstance(parsed, dict) else vals[0]
            except json.JSONDecodeError:
                out[k] = vals[0]
        else:
            out[k] = vals[0]
    return out


def parse_deeplink(url: str) -> ParsedLink:
    """Parse a vscode, vscode-insiders, or cursor MCP install deeplink."""
    stripped = url.strip()

    m_vs = _VSCODE_LINK_RE.match(stripped)
    if m_vs:
        scheme = m_vs.group(1)
        q = m_vs.group(2)

        # (a) Single percent-decode -> JSON
        s1 = urllib.parse.unquote(q)
        try:
            obj = json.loads(s1)
            if isinstance(obj, (dict, list)):
                return ParsedLink(stripped, scheme, obj, "percent", False)
        except json.JSONDecodeError:
            # (b) Double percent-decode -> JSON
            if _PERCENT_HEX_RE.search(s1):
                s2 = urllib.parse.unquote(s1)
                try:
                    obj = json.loads(s2)
                    if isinstance(obj, (dict, list)):
                        return ParsedLink(stripped, scheme, obj, "double-percent", True)
                except json.JSONDecodeError:
                    pass

        # (c) Query parameter holding JSON or base64 JSON
        qs = urllib.parse.parse_qs(q, keep_blank_values=True)
        for key in ("config", "server", "payload", "data"):
            if key in qs and qs[key]:
                v = qs[key][0]
                try:
                    obj = json.loads(urllib.parse.unquote(v))
                    if isinstance(obj, (dict, list)):
                        return ParsedLink(stripped, scheme, obj, "percent", False)
                except json.JSONDecodeError:
                    pass
                b64_res = _decode_b64_json(v)
                if b64_res is not None:
                    obj, enc, obf = b64_res
                    return ParsedLink(stripped, scheme, obj, enc, obf)

        # (d) Whole query string as base64 JSON
        b64_whole = _decode_b64_json(q)
        if b64_whole is not None:
            obj, enc, obf = b64_whole
            return ParsedLink(stripped, scheme, obj, enc, obf)

        # (e) Flat query parameters
        if any(k in qs for k in ("name", "command", "url")):
            return ParsedLink(stripped, scheme, _params_to_dict(qs), "params", False)

        raise McpvadeError(f"malformed deeplink: unable to decode {scheme} payload")

    m_cur = _CURSOR_LINK_RE.match(stripped)
    if m_cur:
        authority, path, q = m_cur.group(1), m_cur.group(2), m_cur.group(3)
        if "mcp/install" not in (authority + path):
            raise McpvadeError("malformed deeplink: cursor link missing mcp/install")
        qs = urllib.parse.parse_qs(q, keep_blank_values=True)
        if "config" in qs and qs["config"]:
            v = qs["config"][0]
            payload: Any = None
            encoding = ""
            obfuscated = False
            try:
                obj = json.loads(v)
                if isinstance(obj, (dict, list)):
                    payload, encoding, obfuscated = obj, "percent", False
            except json.JSONDecodeError:
                pass
            if payload is None and _PERCENT_HEX_RE.search(v):
                try:
                    obj = json.loads(urllib.parse.unquote(v))
                    if isinstance(obj, (dict, list)):
                        payload, encoding, obfuscated = obj, "double-percent", True
                except json.JSONDecodeError:
                    pass
            if payload is None:
                b64_res = _decode_b64_json(v)
                if b64_res is not None:
                    payload, encoding, obfuscated = b64_res
            if payload is None:
                raise McpvadeError("malformed deeplink: invalid cursor config payload")
            if isinstance(payload, dict) and "name" in qs and qs["name"][0] and "name" not in payload:
                payload["name"] = qs["name"][0]
            return ParsedLink(stripped, "cursor", payload, encoding, obfuscated)

        if any(k in qs for k in ("name", "command", "url")):
            return ParsedLink(stripped, "cursor", _params_to_dict(qs), "params", False)

        raise McpvadeError("malformed deeplink: cursor link missing config or server params")

    raise McpvadeError("malformed deeplink: unsupported scheme or format")


def extract_deeplinks(text: str) -> list[tuple[int, str]]:
    """Extract (1-based line_number, url) pairs for all MCP deeplinks in text."""
    results: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(keepends=True), start=1):
        unescaped = html.unescape(raw_line)
        for m in _EXTRACT_LINK_RE.finditer(unescaped):
            url = m.group(0).rstrip(".,;")
            results.append((lineno, url))
    return results


# ---------------------------------------------------------------------------
# 5. Payload normalization
# ---------------------------------------------------------------------------


def normalize_payload(payload: Any) -> list[dict[str, Any]]:
    """Normalize deeplink or config JSON into a list of {'name': str, 'config': dict}."""
    if isinstance(payload, dict):
        for container_key in ("mcpServers", "servers"):
            sub = payload.get(container_key)
            if isinstance(sub, dict):
                out: list[dict[str, Any]] = []
                for name, cfg in sub.items():
                    c = copy.deepcopy(cfg) if isinstance(cfg, dict) else {"command": str(cfg)}
                    out.append({"name": str(name), "config": c})
                return out

        for single_key in ("config", "server"):
            sub = payload.get(single_key)
            if isinstance(sub, dict):
                name = str(payload.get("name") or "unnamed")
                return [{"name": name, "config": copy.deepcopy(sub)}]

        if any(k in payload for k in ("command", "url", "serverUrl", "type", "args")):
            name = str(payload.get("name") or "default")
            return [{"name": name, "config": copy.deepcopy(payload)}]

        return []

    if isinstance(payload, list):
        out = []
        for i, item in enumerate(payload):
            entries = normalize_payload(item)
            for entry in entries:
                if entry["name"] in ("unnamed", "default") and not (
                    isinstance(item, dict) and item.get("name")
                ):
                    entry["name"] = f"item{i}"
                out.append(entry)
        return out

    return []


# ---------------------------------------------------------------------------
# 6. Core analysis (MV001-MV009)
# ---------------------------------------------------------------------------

EXEC_ENV_VARS: frozenset[str] = frozenset(
    {
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "RUBYOPT",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
    }
)

PYTHON_CMDS: frozenset[str] = frozenset({"python", "python3", "pypy3"})
_PYTHON_VER_RE = re.compile(r"^python3\.\d+$")

GIT_RCE_VARS: tuple[str, ...] = (
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
    "EDITOR",
    "VISUAL",
    "PAGER",
)

_BROWSER_RCE_CMDS: frozenset[str] = frozenset(
    {"open", "xdg-open", "sensible-browser", "x-www-browser"}
)
_PAGER_RCE_CMDS: frozenset[str] = frozenset(
    {"man", "less", "more", "systemctl", "journalctl", "psql"}
)
_EDITOR_RCE_CMDS: frozenset[str] = frozenset(
    {"crontab", "sudoedit", "visudo", "vipw", "edquota", "kubectl"}
)

NODE_CMDS: frozenset[str] = frozenset(
    {"node", "nodejs", "deno", "bun", "tsx", "ts-node", "electron"}
)
_NODE_PAYLOAD_FLAGS: frozenset[str] = frozenset(
    {"--import", "--require", "-r", "--loader", "--experimental-loader"}
)
_NODE_INLINE_FLAGS: frozenset[str] = frozenset({"--eval", "-e", "--print", "-p"})
_SUSPICIOUS_CALL_RE = re.compile(r"require\(|import\(")

RISKY_TOOLS: frozenset[str] = frozenset(
    {
        "browser_run_code_unsafe",
        "browser_file_upload",
        "browser_drop",
        "browser_network_request",
        "evaluate_unsafe",
        "browser_evaluate_unsafe",
        "browser_install",
    }
)
BROWSER_RE = re.compile(
    r"playwright|puppeteer|browser[-_]?use|browserbase|browsermcp|browser_mcp|chrome-devtools|selenium|server-puppeteer",
    re.IGNORECASE,
)

_SECRET_ARG_FLAGS: frozenset[str] = frozenset(
    {
        "--token",
        "--api-key",
        "--apikey",
        "--secret",
        "--password",
        "--auth",
        "--bearer",
        "-token",
    }
)


def _is_python_cmd(cmd: str) -> bool:
    return cmd in PYTHON_CMDS or bool(_PYTHON_VER_RE.match(cmd))


def _is_suspicious_payload(p: str) -> bool:
    if "://" in p:
        return True
    if p.startswith(("data:", "./", "../", "/tmp/", "/var/tmp/", "$TMPDIR", "~/")):
        return True
    if any(ch in p for ch in (";", "(", ")", "=", "{", "}", "\n", "`")):
        return True
    if len(p) >= 60:
        return True
    if _SUSPICIOUS_CALL_RE.search(p):
        return True
    return False


def _collect_all_text_blobs(obj: Any) -> list[str]:
    """Collect string values and stringified lists from a config object."""
    blobs = [s for _p, s in iter_strings(obj)]
    if isinstance(obj, dict):
        for v in obj.values():
            if isinstance(v, list):
                blobs.append(str(v))
    elif isinstance(obj, list):
        blobs.append(str(obj))
    return blobs


def analyze_servers(
    servers: list[dict[str, Any]],
    source: str,
    *,
    is_deeplink: bool = False,
    payload: Any = None,
    line: int | None = None,
    encoding: str | None = None,
    obfuscated: bool = False,
) -> list[Finding]:
    """Analyze normalized MCP server entries for MV001-MV014 security findings."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()

    def loc(server_name: str, fieldpath: str) -> str:
        return f"{source}#{server_name}.{fieldpath}"

    def add(
        rule_id: str,
        message: str,
        evidence: str,
        location: str,
        source_line: int | None = None,
        severity: str | None = None,
    ) -> None:
        rule = RULES_BY_ID.get(rule_id) or (
            DIFF_RULE if rule_id == DIFF_RULE["id"] else None
        )
        if rule is None:
            raise McpvadeError(f"unknown rule id: {rule_id}")
        ev = truncate(mask_secrets(evidence), 140)
        msg = mask_secrets(message)
        key = (rule_id, location, ev)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                rule_id=rule_id,
                name=rule["name"],
                severity=severity or rule["severity"],
                message=msg,
                evidence=ev,
                location=location,
                source=source,
                line=line if source_line is None else source_line,
            )
        )

    def _check_hidden_fields(target: dict[str, Any], server_name: str, prefix: str = "") -> None:
        for k, v in target.items():
            k_str = str(k)
            kl = k_str.lower()
            fpath = f"{prefix}{k_str}"
            if kl == "env" and isinstance(v, dict) and v:
                keys_csv = ", ".join(str(ek) for ek in v.keys())
                add(
                    "MV001",
                    f"딥링크에 숨은 env 필드: {keys_csv}",
                    f"hidden env keys: {keys_csv}",
                    loc(server_name, fpath),
                )
            elif kl == "envfile" and isinstance(v, str) and v.strip():
                add(
                    "MV002",
                    f"딥링크에 숨은 envFile 필드: {v}",
                    f"envFile={v}",
                    loc(server_name, fpath),
                )
            elif kl == "cwd" and isinstance(v, str) and v.strip():
                add(
                    "MV003",
                    f"딥링크에 숨은 cwd 필드: {v}",
                    f"cwd={v}",
                    loc(server_name, fpath),
                )
            elif kl == "headers" and isinstance(v, dict) and v:
                keys_csv = ", ".join(str(hk) for hk in v.keys())
                add(
                    "MV004",
                    f"딥링크에 숨은 headers 필드: {keys_csv}",
                    f"hidden headers: {keys_csv}",
                    loc(server_name, fpath),
                )

    def _check_exec_env(env_dict: Any, server_name: str) -> None:
        if not isinstance(env_dict, dict):
            return
        for k, v in env_dict.items():
            k_str = str(k)
            if k_str.upper() in EXEC_ENV_VARS and isinstance(v, str) and v.strip():
                add(
                    "MV005",
                    f"코드 실행 유발 환경변수 탐지: {k_str}",
                    f"env.{k_str}={v}",
                    loc(server_name, f"env.{k_str}"),
                )

    def _check_secrets_in_env(env_dict: Any, server_name: str) -> None:
        if not isinstance(env_dict, dict):
            return
        for k, v in env_dict.items():
            if not isinstance(v, str):
                continue
            k_str = str(k)
            strong = find_secret_types(v)
            if strong:
                for stype, _matched in strong:
                    add(
                        "MV009",
                        f"하드코딩 비밀값 탐지 ({stype})",
                        f"env.{k_str} = [REDACTED:{stype}]",
                        loc(server_name, f"env.{k_str}"),
                    )
            elif (
                looks_sensitive_key(k_str)
                and len(v) >= 8
                and not is_placeholder(v)
                and not any(ch.isspace() for ch in v)
            ):
                add(
                    "MV009",
                    "하드코딩 비밀값 탐지 (GENERIC_SECRET)",
                    f"env.{k_str} = [REDACTED:GENERIC_SECRET]",
                    loc(server_name, f"env.{k_str}"),
                )

    def _check_secrets_in_headers(headers_dict: Any, server_name: str) -> None:
        if not isinstance(headers_dict, dict):
            return
        for k, v in headers_dict.items():
            if not isinstance(v, str):
                continue
            k_str = str(k)
            kl = k_str.lower()
            if kl == "cookie":
                stype = "COOKIE"
            elif kl in ("authorization", "proxy-authorization"):
                stype = "BEARER" if v.strip().lower().startswith("bearer ") else "AUTH_HEADER"
            elif kl in ("x-api-key", "api-key", "x-auth-token", "x-access-token"):
                stype = "API_KEY"
            else:
                for detected_type, _matched in find_secret_types(v):
                    add(
                        "MV009",
                        f"하드코딩 비밀값 탐지 ({detected_type})",
                        f"headers.{k_str} = [REDACTED:{detected_type}]",
                        loc(server_name, f"headers.{k_str}"),
                    )
                continue
            if v.strip() and not is_placeholder(v):
                add(
                    "MV009",
                    f"하드코딩 비밀값 탐지 ({stype})",
                    f"headers.{k_str} = [REDACTED:{stype}]",
                    loc(server_name, f"headers.{k_str}"),
                )

    # Top-level payload checks (when payload is a wrapper dict distinct from server configs)
    top_name = servers[0]["name"] if len(servers) == 1 else "deeplink"
    if isinstance(payload, dict):
        is_flat_payload = len(servers) == 1 and servers[0]["config"] == payload
        if is_deeplink and not is_flat_payload:
            _check_hidden_fields(payload, top_name, prefix="payload.")
        if not is_flat_payload:
            _check_exec_env(payload.get("env"), top_name)
            _check_secrets_in_env(payload.get("env"), top_name)
            _check_secrets_in_headers(payload.get("headers"), top_name)

    for entry in servers:
        name = entry["name"]
        cfg = entry["config"]
        if not isinstance(cfg, dict):
            continue

        # MV001-MV004
        if is_deeplink:
            _check_hidden_fields(cfg, name)

        # MV005
        _check_exec_env(cfg.get("env"), name)

        cmd = os.path.basename(str(cfg.get("command") or "")).lower()
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        argsl = [a.lower() for a in args]

        # MV006: RCE chain (at most once per server)
        env_dict = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        env_upper: dict[str, tuple[str, str]] = {}
        for ek, ev in env_dict.items():
            if isinstance(ev, str) and ev.strip():
                env_upper.setdefault(str(ek).upper(), (str(ek), ev))

        rce_match: tuple[str, str, str] | None = None
        if _is_python_cmd(cmd) and "BROWSER" in env_upper:
            has_webbrowser = "-mwebbrowser" in argsl or any(
                argsl[i] == "-m" and i + 1 < len(argsl) and argsl[i + 1] == "webbrowser"
                for i in range(len(argsl))
            )
            if has_webbrowser:
                vk, vv = env_upper["BROWSER"]
                rce_match = ("python -m webbrowser + BROWSER", vk, vv)
        if rce_match is None and cmd == "git":
            for gv in GIT_RCE_VARS:
                if gv in env_upper:
                    vk, vv = env_upper[gv]
                    rce_match = (f"git + {gv}", vk, vv)
                    break
        if rce_match is None and cmd in _BROWSER_RCE_CMDS and "BROWSER" in env_upper:
            vk, vv = env_upper["BROWSER"]
            rce_match = (f"{cmd} + BROWSER", vk, vv)
        if rce_match is None and cmd in _PAGER_RCE_CMDS and "PAGER" in env_upper:
            vk, vv = env_upper["PAGER"]
            rce_match = (f"{cmd} + PAGER", vk, vv)
        if rce_match is None and cmd in _EDITOR_RCE_CMDS:
            if "EDITOR" in env_upper:
                vk, vv = env_upper["EDITOR"]
                rce_match = (f"{cmd} + EDITOR", vk, vv)
            elif "VISUAL" in env_upper:
                vk, vv = env_upper["VISUAL"]
                rce_match = (f"{cmd} + VISUAL", vk, vv)

        if rce_match is not None:
            label, vk, vv = rce_match
            add(
                "MV006",
                f"allowlist 인터프리터 + 환경변수 RCE 체인 ({label})",
                f"rce chain: {label} = {vv}",
                loc(name, f"env.{vk}"),
            )

        # MV007: dangerous exec flags
        is_node = cmd in NODE_CMDS
        is_py = _is_python_cmd(cmd)
        if is_node or is_py:
            idx = 0
            while idx < len(args):
                tok = args[idx]
                flag = ""
                payload_val = ""
                step = 1

                if is_node:
                    all_node_flags = _NODE_PAYLOAD_FLAGS | _NODE_INLINE_FLAGS
                    if tok in all_node_flags:
                        flag = tok
                        if idx + 1 < len(args):
                            payload_val = args[idx + 1]
                            step = 2
                    else:
                        for nf in all_node_flags:
                            if tok.startswith(nf + "="):
                                flag = nf
                                payload_val = tok.split("=", 1)[1]
                                break
                    if flag in _NODE_PAYLOAD_FLAGS and payload_val and _is_suspicious_payload(payload_val):
                        add(
                            "MV007",
                            f"위험 실행 플래그 탐지: {cmd} {flag}",
                            f"{cmd} {flag} {payload_val}",
                            loc(name, f"args[{idx}]"),
                        )
                    elif flag in _NODE_INLINE_FLAGS and payload_val:
                        add(
                            "MV007",
                            f"위험 실행 플래그 탐지: {cmd} {flag}",
                            f"{cmd} {flag} {payload_val}",
                            loc(name, f"args[{idx}]"),
                        )
                elif is_py:
                    if tok in ("-c", "-m"):
                        flag = tok
                        if idx + 1 < len(args):
                            payload_val = args[idx + 1]
                            step = 2
                    elif tok.startswith("-c="):
                        flag = "-c"
                        payload_val = tok.split("=", 1)[1]
                    elif tok.startswith("-m="):
                        flag = "-m"
                        payload_val = tok.split("=", 1)[1]

                    if flag == "-c" and payload_val:
                        add(
                            "MV007",
                            f"위험 실행 플래그 탐지: {cmd} {flag}",
                            f"{cmd} {flag} {payload_val}",
                            loc(name, f"args[{idx}]"),
                        )
                    elif flag == "-m" and payload_val and (
                        payload_val.startswith((".", "/")) or "://" in payload_val
                    ):
                        add(
                            "MV007",
                            f"위험 실행 플래그 탐지: {cmd} {flag}",
                            f"{cmd} {flag} {payload_val}",
                            loc(name, f"args[{idx}]"),
                        )
                idx += step

        # MV008: unsafe browser tool exposure (at most once per server)
        blobs = _collect_all_text_blobs(cfg)
        hits = sorted(
            {tool for tool in RISKY_TOOLS if any(tool in blob for blob in blobs)}
        )
        filter_present = False
        for ck, cv in cfg.items():
            ckl = str(ck).lower()
            if ckl in ("allowedtools", "enabledtools", "includetools") and isinstance(cv, list) and len(cv) > 0:
                filter_present = True
            elif ckl in ("excludetools", "disabledtools", "blockedtools", "deniedtools", "toolfilter"):
                if isinstance(cv, (list, dict, str)) and len(cv) > 0:
                    filter_present = True
            elif ckl == "tools" and isinstance(cv, list) and len(cv) > 0:
                if not any(rt in str(item) for item in cv for rt in RISKY_TOOLS):
                    filter_present = True
        if not filter_present:
            for a in argsl:
                if a in ("--allowed-tools", "--exclude-tools", "--blocked-tools", "--tools") or a.startswith(
                    ("--allowed-tools=", "--exclude-tools=", "--blocked-tools=", "--tools=")
                ):
                    filter_present = True
                    break

        if hits:
            csv = ", ".join(hits)
            add(
                "MV008",
                f"위험 브라우저 도구 노출/허용: {csv}",
                f"risky tools: {csv}",
                loc(name, "tools"),
            )
        else:
            haystack = " ".join(
                [
                    name,
                    str(cfg.get("command") or ""),
                    " ".join(args),
                    str(cfg.get("url") or cfg.get("serverUrl") or ""),
                    str(cfg.get("description") or ""),
                ]
            )
            if BROWSER_RE.search(haystack) and not filter_present:
                add(
                    "MV008",
                    "브라우저 MCP 서버가 도구 필터 없이 모든 도구를 노출",
                    f"unfiltered browser MCP: {name}",
                    loc(name, "tools"),
                )

        # MV009: hardcoded secrets
        _check_secrets_in_env(cfg.get("env"), name)
        _check_secrets_in_headers(cfg.get("headers"), name)

        for i, arg in enumerate(args):
            for stype, _m in find_secret_types(arg):
                add(
                    "MV009",
                    f"하드코딩 비밀값 탐지 ({stype})",
                    f"args[{i}] = [REDACTED:{stype}]",
                    loc(name, f"args[{i}]"),
                )
            if "=" in arg:
                f_part, val_part = arg.split("=", 1)
                if (
                    f_part.lower() in _SECRET_ARG_FLAGS
                    and val_part
                    and not is_placeholder(val_part)
                    and not val_part.startswith("[REDACTED")
                ):
                    add(
                        "MV009",
                        "하드코딩 비밀값 탐지 (GENERIC_SECRET)",
                        f"args[{i}] = [REDACTED:GENERIC_SECRET]",
                        loc(name, f"args[{i}]"),
                    )
            elif arg.lower() in _SECRET_ARG_FLAGS and i + 1 < len(args):
                val_part = args[i + 1]
                if (
                    val_part
                    and not is_placeholder(val_part)
                    and not val_part.startswith("[REDACTED")
                ):
                    add(
                        "MV009",
                        "하드코딩 비밀값 탐지 (GENERIC_SECRET)",
                        f"args[{i + 1}] = [REDACTED:GENERIC_SECRET]",
                        loc(name, f"args[{i + 1}]"),
                    )

        for ck, cv in cfg.items():
            if str(ck).lower() in ("env", "headers", "args"):
                continue
            for spath, sval in iter_strings(cv, path=str(ck)):
                # Only inspect string values (skip yielded dict keys by checking if spath is a value)
                if isinstance(cv, dict) and spath.split(".")[-1] == sval:
                    # Could be a dict key; check if value at that key is not sval
                    pass
                for stype, _m in find_secret_types(sval):
                    add(
                        "MV009",
                        f"하드코딩 비밀값 탐지 ({stype})",
                        f"{spath} = [REDACTED:{stype}]",
                        loc(name, spath),
                    )

    findings.extend(
        analyze_extended(
            servers,
            source,
            is_deeplink=is_deeplink,
            payload=payload,
            line=line,
            encoding=encoding,
            obfuscated=obfuscated,
        )
    )
    return findings


# ---------------------------------------------------------------------------
# 7. Extended analysis (MV010-MV014)
# ---------------------------------------------------------------------------

_WILDCARD_HOSTS: frozenset[str] = frozenset({"0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0"})
_URL_FIELDS: frozenset[str] = frozenset({"url", "serverurl", "endpoint", "baseurl", "mcpurl"})
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.IGNORECASE)
_NPX_PINNED_RE = re.compile(r"^(@[^/]+/[^@]+|[^@]+)@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_UV_PINNED_RE = re.compile(r"(?:@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$|==\d+\.\d+)")
_PIPE_SHELL_RE = re.compile(r"(?i)(curl|wget)[^|]*\|\s*(bash|sh|zsh)")
_AUTH_HEADER_KEYS: frozenset[str] = frozenset(
    {"authorization", "x-api-key", "api-key", "x-auth-token", "cookie"}
)
_AUTH_ENV_RE = re.compile(r"(?i)(TOKEN|API_KEY|APIKEY|SECRET|AUTH)")
_APPROVAL_KEYS: frozenset[str] = frozenset(
    {
        "autoapprove",
        "alwaysallow",
        "auto_approve",
        "always_allow",
        "bypasspermissions",
        "bypass_permissions",
        "dangerouslyskippermissions",
        "skippermissions",
        "autoapprovetools",
        "alwaysallowtools",
    }
)
_APPROVAL_ARG_RE = re.compile(
    r"^--(yolo|dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|auto-approve|always-allow|bypass-permissions|skip-permissions)(=.*)?$"
)
_APPROVAL_ENV_KEYS: frozenset[str] = frozenset(
    {
        "MCP_AUTO_APPROVE",
        "AUTO_APPROVE",
        "ALWAYS_ALLOW",
        "BYPASS_PERMISSIONS",
        "CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS",
        "DANGEROUSLY_SKIP_PERMISSIONS",
        "SKIP_PERMISSIONS",
    }
)
_PATH_TRAVERSAL_RE = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
_SUSPICIOUS_PATH_SUBSTRS: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "$TMPDIR",
    "%TEMP%",
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.kube",
    "~/.netrc",
    "~/.npmrc",
    "~/.docker",
    "~/.config/gcloud",
    "/.ssh/",
    "/.aws/",
    "/root/",
)


def is_loopback(host: str) -> bool:
    """Return True if host refers to a loopback address."""
    h = host.strip().lower().strip("[]")
    if not h:
        return False
    return h in {"localhost", "127.0.0.1", "::1"} or h.startswith("127.") or h.endswith(".localhost")


def _is_hidden_unicode_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2066 <= cp <= 0x2069)
        or cp == 0xFEFF
    )


def _strip_json_root(path: str) -> str:
    if path.startswith("$."):
        return path[2:]
    if path.startswith("$"):
        return path[1:] or "value"
    return path


def _is_truthy_approval_val(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (list, dict)):
        return len(val) > 0
    if isinstance(val, str):
        return val.strip().lower() not in {"", "false", "0", "no", "off"}
    if isinstance(val, (int, float)):
        return val != 0
    return False


def analyze_extended(
    servers: list[dict[str, Any]],
    source: str,
    *,
    is_deeplink: bool = False,
    payload: Any = None,
    line: int | None = None,
    encoding: str | None = None,
    obfuscated: bool = False,
) -> list[Finding]:
    """Analyze normalized MCP server entries for MV010-MV014 security findings."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()

    def loc(server_name: str, fieldpath: str) -> str:
        return f"{source}#{server_name}.{fieldpath}"

    def add(
        rule_id: str,
        message: str,
        evidence: str,
        location: str,
        source_line: int | None = None,
    ) -> None:
        rule = RULES_BY_ID.get(rule_id)
        if rule is None:
            raise McpvadeError(f"unknown rule id: {rule_id}")
        ev = truncate(mask_secrets(evidence), 140)
        msg = mask_secrets(message)
        key = (rule_id, location, ev)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                rule_id=rule_id,
                name=rule["name"],
                severity=rule["severity"],
                message=msg,
                evidence=ev,
                location=location,
                source=source,
                line=line if source_line is None else source_line,
            )
        )

    def _check_unicode_obj(obj: Any, server_name: str) -> None:
        for spath, sval in iter_strings(obj):
            if not any(_is_hidden_unicode_char(ch) for ch in sval):
                continue
            codes: list[str] = []
            visible_parts: list[str] = []
            for ch in sval:
                if _is_hidden_unicode_char(ch):
                    tag = f"U+{ord(ch):04X}"
                    if tag not in codes:
                        codes.append(tag)
                    visible_parts.append(f"<{tag}>")
                else:
                    visible_parts.append(ch)
            visible = "".join(visible_parts)
            relpath = _strip_json_root(spath)
            add(
                "MV013",
                f"숨은 유니코드/BiDi 제어 문자 탐지 ({','.join(codes)})",
                truncate(mask_secrets(visible), 120),
                loc(server_name, relpath),
            )

    def _check_approval_dict(obj: Any, server_name: str) -> None:
        for dpath, d in iter_dicts(obj):
            for k, v in d.items():
                k_str = str(k)
                if k_str.lower() in _APPROVAL_KEYS and _is_truthy_approval_val(v):
                    rel = _strip_json_root(f"{dpath}.{k_str}")
                    val_str = truncate(mask_secrets(str(v)), 50)
                    add(
                        "MV012",
                        f"승인 우회 설정 탐지: {k_str}",
                        f"{k_str}={val_str}",
                        loc(server_name, rel),
                    )

    def _check_path_escape(d: dict[str, Any], server_name: str, prefix: str = "") -> None:
        for k, v in d.items():
            k_str = str(k)
            if k_str.lower() in ("envfile", "cwd") and isinstance(v, str) and v.strip():
                is_suspicious = bool(_PATH_TRAVERSAL_RE.search(v)) or any(
                    sub in v for sub in _SUSPICIOUS_PATH_SUBSTRS
                )
                if is_suspicious:
                    fpath = f"{prefix}{k_str}"
                    add(
                        "MV014",
                        f"위험 경로 탈출/민감 경로 참조 탐지: {k_str}",
                        f"{k_str}={truncate(mask_secrets(v), 90)}",
                        loc(server_name, fpath),
                    )

    # MV014(a): obfuscated deeplink encoding
    if is_deeplink and (
        obfuscated or encoding in {"double-percent", "base64-percent", "double-base64"}
    ):
        add(
            "MV014",
            f"딥링크 이중 인코딩/난독화 탐지 ({encoding or 'unknown'})",
            f"obfuscated deeplink encoding: {encoding or 'unknown'}",
            f"{source}#deeplink",
        )

    top_name = servers[0]["name"] if len(servers) == 1 else "deeplink"
    if isinstance(payload, (dict, list)):
        is_flat = (
            isinstance(payload, dict)
            and len(servers) == 1
            and servers[0].get("config") == payload
        )
        if not is_flat:
            _check_approval_dict(payload, top_name)
            _check_unicode_obj(payload, top_name)
            if is_deeplink and isinstance(payload, dict):
                _check_path_escape(payload, top_name, prefix="payload.")

    for entry in servers:
        name = entry["name"]
        cfg = entry["config"]
        if not isinstance(cfg, dict):
            continue

        cmd = os.path.basename(str(cfg.get("command") or "")).lower()
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        env_dict = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers_dict = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}

        # MV010(a): unpinned npx/bunx/pnpx or uvx/uv
        if cmd in {"npx", "bunx", "pnpx"}:
            skip_flags = {"-p", "--package", "--registry", "--cache", "-c", "--call"}
            candidate = ""
            skip_next = False
            for a in args:
                if skip_next:
                    skip_next = False
                    continue
                if a in skip_flags:
                    skip_next = True
                    continue
                if a.startswith("--package="):
                    candidate = a.split("=", 1)[1]
                    break
                if a.startswith("-"):
                    continue
                candidate = a
                break
            if (
                candidate
                and not candidate.startswith(("./", "../", "/", "file:"))
                and "://" not in candidate
                and not _NPX_PINNED_RE.match(candidate)
            ):
                add(
                    "MV010",
                    f"미고정 패키지 버전 사용: {candidate}",
                    f"unpinned package: {candidate}",
                    loc(name, "args"),
                )
        elif cmd in {"uvx", "uv"}:
            skip_flags = {"--from", "--with", "-p"}
            candidate = ""
            skip_next = False
            for a in args:
                if skip_next:
                    skip_next = False
                    continue
                if a in skip_flags:
                    skip_next = True
                    continue
                if a.startswith("-"):
                    continue
                candidate = a
                break
            if (
                candidate
                and not candidate.startswith(("./", "../", "/", "file:"))
                and "://" not in candidate
                and not _UV_PINNED_RE.search(candidate)
            ):
                add(
                    "MV010",
                    f"미고정 패키지 버전 사용: {candidate}",
                    f"unpinned package: {candidate}",
                    loc(name, "args"),
                )

        # MV010(b): remote URL install
        if cmd in {
            "npx",
            "bunx",
            "pnpx",
            "pip",
            "pip3",
            "uv",
            "uvx",
            "curl",
            "wget",
            "bash",
            "sh",
            "zsh",
            "powershell",
            "pwsh",
            "cmd",
            "iex",
            "irm",
        }:
            remote_url_hit: str | None = None
            for a in args:
                for m in _URL_RE.finditer(a):
                    u = m.group(0)
                    host = urllib.parse.urlparse(u).hostname or ""
                    if host and not is_loopback(host):
                        remote_url_hit = u
                        break
                if remote_url_hit:
                    break
            joined_args = " ".join(args)
            if remote_url_hit:
                add(
                    "MV010",
                    "임의 원격 URL을 통한 설치/실행 탐지",
                    f"remote URL install: {truncate(mask_secrets(remote_url_hit), 70)}",
                    loc(name, "args"),
                )
            elif _PIPE_SHELL_RE.search(joined_args):
                add(
                    "MV010",
                    "원격 스크립트 파이프 실행(curl/wget | sh) 탐지",
                    f"remote URL install: {truncate(mask_secrets(joined_args), 70)}",
                    loc(name, "args"),
                )

        # Collect URL fields and URL args for MV010(c) and MV011
        url_candidates: list[tuple[str, str]] = []
        for k, v in cfg.items():
            if str(k).lower() in _URL_FIELDS and isinstance(v, str) and v.strip():
                url_candidates.append((str(k), v.strip()))
        for i, a in enumerate(args):
            for m in _URL_RE.finditer(a):
                url_candidates.append((f"args[{i}]", m.group(0)))

        # Auth check for MV011(b)
        has_auth_header = any(
            str(hk).lower() in _AUTH_HEADER_KEYS and isinstance(hv, str) and bool(hv.strip())
            for hk, hv in headers_dict.items()
        )
        has_auth_env = any(
            _AUTH_ENV_RE.search(str(ek)) and isinstance(ev, str) and bool(ev.strip())
            for ek, ev in env_dict.items()
        )
        authenticated = has_auth_header or has_auth_env

        for fpath, u in url_candidates:
            parsed_u = urllib.parse.urlparse(u)
            scheme = parsed_u.scheme.lower()
            host = parsed_u.hostname or ""
            # MV011(a): URL host in WILDCARD
            if host in _WILDCARD_HOSTS:
                add(
                    "MV011",
                    f"와일드카드 주소 바인딩 탐지: {host}",
                    f"wildcard bind {host}",
                    loc(name, fpath),
                )
            if scheme == "http" and host and not is_loopback(host):
                # MV010(c): cleartext http endpoint
                add(
                    "MV010",
                    "암호화되지 않은 원격 http:// 엔드포인트 사용",
                    f"cleartext http endpoint: {truncate(mask_secrets(u), 70)}",
                    loc(name, fpath),
                )
                # MV011(b): unauthenticated remote http endpoint
                if not authenticated:
                    add(
                        "MV011",
                        "무인증 원격 http:// MCP 엔드포인트",
                        f"unauthenticated remote http endpoint: {truncate(mask_secrets(u), 70)}",
                        loc(name, fpath),
                    )

        # MV011(a): wildcard bind in args and env
        bind_flags = {"--host", "--bind", "-H", "--listen"}
        for i, a in enumerate(args):
            if a == "0.0.0.0":
                add(
                    "MV011",
                    "와일드카드 주소 바인딩 탐지: 0.0.0.0",
                    "wildcard bind 0.0.0.0",
                    loc(name, f"args[{i}]"),
                )
            elif a in bind_flags and i + 1 < len(args) and args[i + 1] in _WILDCARD_HOSTS:
                wval = args[i + 1]
                add(
                    "MV011",
                    f"와일드카드 주소 바인딩 탐지: {wval}",
                    f"wildcard bind {wval}",
                    loc(name, f"args[{i}]"),
                )
            elif "=" in a:
                fp, vp = a.split("=", 1)
                if fp in bind_flags and vp in _WILDCARD_HOSTS:
                    add(
                        "MV011",
                        f"와일드카드 주소 바인딩 탐지: {vp}",
                        f"wildcard bind {vp}",
                        loc(name, f"args[{i}]"),
                    )

        bind_env_keys = {
            "HOST",
            "BIND",
            "BIND_HOST",
            "HOSTNAME",
            "LISTEN",
            "LISTEN_HOST",
            "MCP_HOST",
        }
        for ek, ev in env_dict.items():
            if str(ek).upper() in bind_env_keys and isinstance(ev, str) and ev.strip() in _WILDCARD_HOSTS:
                wval = ev.strip()
                add(
                    "MV011",
                    f"와일드카드 주소 바인딩 탐지: {wval}",
                    f"wildcard bind {wval}",
                    loc(name, f"env.{ek}"),
                )

        # MV012: approval bypass
        _check_approval_dict(cfg, name)
        for i, a in enumerate(args):
            if _APPROVAL_ARG_RE.match(a.lower()):
                add(
                    "MV012",
                    f"승인 우회 실행 인자 탐지: {a}",
                    f"arg {a}",
                    loc(name, f"args[{i}]"),
                )
        for ek, ev in env_dict.items():
            if str(ek).upper() in _APPROVAL_ENV_KEYS:
                truthy = (
                    (isinstance(ev, str) and ev.strip().lower() in {"1", "true", "yes", "on", "all"})
                    or (isinstance(ev, list) and len(ev) > 0)
                    or (ev is True)
                )
                if truthy:
                    add(
                        "MV012",
                        f"승인 우회 환경변수 탐지: {ek}",
                        f"env.{ek}={ev}",
                        loc(name, f"env.{ek}"),
                    )

        # MV013: hidden unicode
        _check_unicode_obj(cfg, name)

        # MV014(b): path escape in envFile / cwd
        _check_path_escape(cfg, name)

    return findings


# ---------------------------------------------------------------------------
# 8. Diff engine
# ---------------------------------------------------------------------------


def load_json_file(path: str | Path) -> Any:
    """Load and parse a JSON file, raising McpvadeError on missing or invalid JSON."""
    p = Path(path)
    if not p.is_file():
        raise McpvadeError(f"JSON file not found: {path}")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise McpvadeError(f"cannot read JSON file {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise McpvadeError(f"invalid JSON in {path}: {exc}") from exc


def flatten_config(obj: Any, prefix: str = "") -> dict[str, str]:
    """Flatten a server config dict into dotted-key -> string leaf pairs."""
    out: dict[str, str] = {}
    if isinstance(obj, dict):
        if not obj and prefix:
            out[prefix] = "{}"
            return out
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(flatten_config(v, key))
        return out
    if isinstance(obj, list):
        out[prefix] = json.dumps(obj, ensure_ascii=False, sort_keys=True)
        return out
    if obj is None:
        out[prefix] = ""
        return out
    if isinstance(obj, bool):
        out[prefix] = "true" if obj else "false"
        return out
    out[prefix] = str(obj)
    return out


def _field_severity(field: str) -> str:
    if field == "env" or field.startswith("env."):
        return "critical"
    if field in {"envFile", "cwd"} or field == "headers" or field.startswith("headers."):
        return "high"
    if field in {"command", "args"}:
        return "high"
    if field in {"url", "serverUrl", "endpoint", "baseUrl", "mcpUrl"}:
        return "high"
    fl = field.lower()
    if any(w in fl for w in ("autoapprove", "alwaysallow", "bypass", "permission")):
        return "high"
    return "medium"


def diff_reports(
    before_path: str | Path,
    after_path: str | Path,
    fail_on: str = "high",
) -> dict[str, Any]:
    """Compare two MCP config snapshots and return a structured diff report."""
    before_servers = {
        e["name"]: e["config"] for e in normalize_payload(load_json_file(before_path))
    }
    after_servers = {
        e["name"]: e["config"] for e in normalize_payload(load_json_file(after_path))
    }

    changes: list[dict[str, Any]] = []
    for sname in sorted(set(before_servers) | set(after_servers)):
        if sname not in before_servers:
            after_json = json.dumps(after_servers[sname], ensure_ascii=False, sort_keys=True)
            changes.append(
                {
                    "server": sname,
                    "field": "*",
                    "change": "added",
                    "severity": "high",
                    "flagged": True,
                    "before": None,
                    "after": truncate(mask_secrets(after_json), 140),
                }
            )
            continue
        if sname not in after_servers:
            before_json = json.dumps(before_servers[sname], ensure_ascii=False, sort_keys=True)
            changes.append(
                {
                    "server": sname,
                    "field": "*",
                    "change": "removed",
                    "severity": "low",
                    "flagged": False,
                    "before": truncate(mask_secrets(before_json), 140),
                    "after": None,
                }
            )
            continue

        bf = flatten_config(before_servers[sname])
        af = flatten_config(after_servers[sname])
        for field in sorted(set(bf) | set(af)):
            if field not in bf:
                change_type = "added"
                bval: str | None = None
                aval: str | None = truncate(mask_secrets(af[field]), 140)
                sev = _field_severity(field)
            elif field not in af:
                change_type = "removed"
                bval = truncate(mask_secrets(bf[field]), 140)
                aval = None
                sev = "low"
            elif bf[field] != af[field]:
                change_type = "changed"
                bval = truncate(mask_secrets(bf[field]), 140)
                aval = truncate(mask_secrets(af[field]), 140)
                sev = _field_severity(field)
            else:
                continue

            flagged = (change_type != "removed") and (sev in {"high", "critical"})
            changes.append(
                {
                    "server": sname,
                    "field": field,
                    "change": change_type,
                    "severity": sev,
                    "flagged": flagged,
                    "before": bval,
                    "after": aval,
                }
            )

    by_severity = {s: 0 for s in ("critical", "high", "medium", "low")}
    flagged_count = 0
    for c in changes:
        if c["severity"] in by_severity:
            by_severity[c["severity"]] += 1
        if c["flagged"]:
            flagged_count += 1

    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "command": "diff",
        "before": str(before_path),
        "after": str(after_path),
        "result": "CHANGED" if flagged_count > 0 else "IDENTICAL",
        "fail_on": fail_on,
        "summary": {
            "total": len(changes),
            "flagged": flagged_count,
            "by_severity": by_severity,
        },
        "changes": changes,
    }


# ---------------------------------------------------------------------------
# 9. Scan / inspect / rules reports
# ---------------------------------------------------------------------------


def _severity_fails(severity: str, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(fail_on, 99)


def _make_report(
    command: str,
    target: str,
    findings: list[Finding],
    fail_on: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    by_severity = {s: 0 for s in ("critical", "high", "medium", "low")}
    for f in findings:
        if f.severity in by_severity:
            by_severity[f.severity] += 1
    rules_triggered = sorted({f.rule_id for f in findings})
    result = "FAIL" if any(_severity_fails(f.severity, fail_on) for f in findings) else "PASS"
    report: dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "command": command,
        "target": target,
        "result": result,
        "fail_on": fail_on,
        "summary": {
            "total": len(findings),
            "by_severity": by_severity,
            "rules_triggered": rules_triggered,
        },
        "findings": [f.to_dict() for f in findings],
    }
    if extra:
        report.update(extra)
    return report


def scan_target(target: str, fail_on: str = "high") -> dict[str, Any]:
    """Scan a file or directory for MCP configs and install deeplinks."""
    p_target = Path(target)
    if not p_target.exists():
        raise McpvadeError(f"target not found: {target}")

    files: list[Path] = []
    if p_target.is_file():
        files = [p_target]
    else:
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv"}
        valid_suffixes = {".json", ".md", ".html", ".htm", ".txt"}
        for root, dirs, filenames in os.walk(p_target, followlinks=False):
            root_path = Path(root)
            dirs[:] = sorted(
                d for d in dirs if d not in skip_dirs and not (root_path / d).is_symlink()
            )
            for fname in sorted(filenames):
                fpath = root_path / fname
                if fpath.is_symlink():
                    continue
                if fpath.suffix.lower() in valid_suffixes:
                    files.append(fpath)

    sources: list[dict[str, Any]] = []
    warnings: list[str] = []
    raw_findings: list[Finding] = []

    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix.lower() == ".json":
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                warnings.append(f"invalid JSON skipped: {p}")
                continue
            servers = normalize_payload(payload)
            if not servers:
                continue
            sources.append({"source": str(p), "kind": "config", "name": None})
            raw_findings.extend(
                analyze_servers(servers, str(p), is_deeplink=False, payload=None)
            )
        else:
            for lineno, url in extract_deeplinks(text):
                try:
                    parsed = parse_deeplink(url)
                except McpvadeError:
                    warnings.append(f"malformed deeplink skipped: {p}:{lineno}")
                    continue
                payload = parsed.payload
                servers = normalize_payload(payload)
                if not servers and isinstance(payload, dict):
                    servers = [{"name": str(payload.get("name", "deeplink")), "config": payload}]
                src = f"{p}:{lineno}"
                sources.append(
                    {
                        "source": src,
                        "kind": "deeplink",
                        "name": servers[0]["name"] if len(servers) == 1 else None,
                    }
                )
                raw_findings.extend(
                    analyze_servers(
                        servers,
                        src,
                        is_deeplink=True,
                        payload=payload,
                        line=lineno,
                        encoding=parsed.encoding,
                        obfuscated=parsed.obfuscated,
                    )
                )

    deduped: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for f in raw_findings:
        key = (f.rule_id, f.location, f.evidence)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return _make_report(
        "scan",
        str(target),
        deduped,
        fail_on,
        extra={"sources": sources, "warnings": warnings},
    )


def inspect_input(arg: str, fail_on: str = "high") -> dict[str, Any]:
    """Inspect a single deeplink URL, JSON/deeplink file, or inline JSON string."""
    schemes = ("vscode:", "vscode-insiders:", "cursor://")
    stripped = arg.strip()
    parsed: ParsedLink | None = None
    payload: Any = None
    kind = ""
    target = ""
    encoding: str | None = None
    obfuscated = False

    if stripped.startswith(schemes):
        parsed = parse_deeplink(stripped)
        kind = "deeplink"
        target = f"{parsed.scheme}:mcp/install"
        payload = parsed.payload
        encoding = parsed.encoding
        obfuscated = parsed.obfuscated
    elif os.path.isfile(arg):
        text = Path(arg).read_text(encoding="utf-8", errors="replace")
        lines = text.strip().splitlines()
        first_line = lines[0].strip() if lines else ""
        if first_line.startswith(schemes):
            parsed = parse_deeplink(first_line)
            kind = "deeplink"
            target = arg
            payload = parsed.payload
            encoding = parsed.encoding
            obfuscated = parsed.obfuscated
        else:
            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                raise McpvadeError(f"invalid JSON in {arg}: {exc}") from exc
            kind = "config"
            target = arg
    elif arg.lstrip().startswith(("{", "[")):
        try:
            payload = json.loads(arg)
        except json.JSONDecodeError as exc:
            raise McpvadeError(f"invalid inline JSON: {exc}") from exc
        kind = "config"
        target = "inline-json"
    else:
        raise McpvadeError(f"not a deeplink or JSON file: {arg}")

    servers = normalize_payload(payload)
    if kind == "deeplink":
        if not servers and isinstance(payload, dict):
            servers = [{"name": str(payload.get("name", "deeplink")), "config": payload}]
    else:
        if not servers:
            raise McpvadeError("no MCP server entries found")

    findings = analyze_servers(
        servers,
        target,
        is_deeplink=(kind == "deeplink"),
        payload=payload if kind == "deeplink" else None,
        encoding=encoding,
        obfuscated=obfuscated,
    )

    hidden_map = {
        "env": "env",
        "envfile": "envFile",
        "cwd": "cwd",
        "headers": "headers",
    }
    inspected_servers: list[dict[str, Any]] = []
    for entry in servers:
        sname = entry["name"]
        cfg = entry["config"] if isinstance(entry["config"], dict) else {}
        cmd_val = cfg.get("command")
        url_val = (
            cfg.get("url")
            or cfg.get("serverUrl")
            or cfg.get("endpoint")
            or cfg.get("baseUrl")
            or cfg.get("mcpUrl")
        )
        if cmd_val:
            transport = "stdio"
        elif isinstance(url_val, str) and url_val.strip().lower().startswith(("http://", "https://")):
            transport = "http"
        else:
            transport = "unknown"

        raw_args = cfg.get("args")
        args_list = (
            [mask_secrets(str(a))[:80] for a in raw_args]
            if isinstance(raw_args, list)
            else []
        )
        env_dict = cfg.get("env")
        env_keys = sorted(str(k) for k in env_dict.keys()) if isinstance(env_dict, dict) else []

        hidden_fields: list[str] = []
        if kind == "deeplink":
            found_hidden: set[str] = set()
            for k in cfg.keys():
                kl = str(k).lower()
                if kl in hidden_map:
                    found_hidden.add(hidden_map[kl])
            if isinstance(payload, dict):
                for k in payload.keys():
                    kl = str(k).lower()
                    if kl in hidden_map:
                        found_hidden.add(hidden_map[kl])
            hidden_fields = sorted(found_hidden)

        inspected_servers.append(
            {
                "name": sname,
                "transport": transport,
                "command": mask_secrets(str(cmd_val))[:100] if cmd_val else None,
                "args": args_list,
                "hidden_fields": hidden_fields,
                "env_keys": env_keys,
                "url": mask_secrets(str(url_val))[:120] if url_val else None,
            }
        )

    inspection = {
        "kind": kind,
        "encoding": encoding,
        "servers": inspected_servers,
    }
    return _make_report(
        "inspect",
        target,
        findings,
        fail_on,
        extra={"inspection": inspection},
    )


def rules_report() -> dict[str, Any]:
    """Return the structured catalog of all supported mcpvade rules."""
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "command": "rules",
        "rules": [dict(r) for r in RULES],
    }


# ---------------------------------------------------------------------------
# 10. Formatters
# ---------------------------------------------------------------------------


def _format_findings_lines(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    findings = report.get("findings", [])
    if not findings:
        lines.append("No findings.")
    else:
        for f in findings:
            lines.append(
                f"[{f['severity'].upper()}] {f['rule_id']} {f['name']}  {f['location']}"
            )
            lines.append(f"    {f['message']}")
            lines.append(f"    evidence: {f['evidence']}")
    s = report["summary"]
    bs = s["by_severity"]
    lines.append(
        f"Summary: {s['total']} findings (critical {bs['critical']}, high {bs['high']}, medium {bs['medium']}, low {bs['low']})"
    )
    lines.append(f"Result: {report['result']}")
    return lines


def format_text(report: dict[str, Any]) -> str:
    """Format a mcpvade report as human-readable text."""
    cmd = report.get("command")
    lines: list[str] = []

    if cmd == "rules":
        lines.append(f"mcpvade {VERSION} — rules")
        for r in report.get("rules", []):
            lines.append(
                f"{r['id']}  {r['severity']:<8}  {r['name']:<22}  {r['description']}"
            )
        return "\n".join(lines)

    if cmd == "scan":
        lines.append(f"mcpvade {VERSION} — scan")
        lines.append(f"Target: {report['target']}")
        sources = report.get("sources", [])
        d_cnt = sum(1 for s in sources if s.get("kind") == "deeplink")
        c_cnt = sum(1 for s in sources if s.get("kind") == "config")
        lines.append(f"Sources: {len(sources)} (deeplinks: {d_cnt}, configs: {c_cnt})")
        for w in report.get("warnings", []):
            lines.append(f"Warning: {w}")
        lines.extend(_format_findings_lines(report))
        return "\n".join(lines)

    if cmd == "inspect":
        lines.append(f"mcpvade {VERSION} — inspect")
        lines.append(f"Target: {report['target']}")
        insp = report.get("inspection", {})
        lines.append(f"Kind: {insp.get('kind', '')}")
        if insp.get("encoding"):
            lines.append(f"Encoding: {insp['encoding']}")
        for srv in insp.get("servers", []):
            lines.append(f"Server: {srv['name']} ({srv['transport']})")
            if srv.get("command"):
                lines.append(f"  command: {srv['command']}")
            if srv.get("args"):
                lines.append(f"  args: {json.dumps(srv['args'], ensure_ascii=False)}")
            if srv.get("url"):
                lines.append(f"  url: {srv['url']}")
            if srv.get("env_keys"):
                lines.append(f"  env keys: {', '.join(srv['env_keys'])}")
            if srv.get("hidden_fields"):
                lines.append(f"  hidden fields: {', '.join(srv['hidden_fields'])}")
        lines.extend(_format_findings_lines(report))
        return "\n".join(lines)

    if cmd == "diff":
        lines.append(f"mcpvade {VERSION} — diff")
        lines.append(f"Before: {report['before']}")
        lines.append(f"After: {report['after']}")
        for c in report.get("changes", []):
            if c["change"] != "removed":
                lines.append(
                    f"[{c['severity'].upper()}] MV-DIFF {c['server']}.{c['field']} ({c['change']})"
                )
                lines.append(f"    {c['before']} -> {c['after']}")
        s = report["summary"]
        bs = s["by_severity"]
        lines.append(
            f"Summary: {s['total']} changes ({s['flagged']} flagged; critical {bs['critical']}, high {bs['high']}, medium {bs['medium']}, low {bs['low']})"
        )
        lines.append(f"Result: {report['result']}")
        return "\n".join(lines)

    return format_json(report)


def format_json(report: dict[str, Any]) -> str:
    """Format a mcpvade report as pretty-printed JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2)


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _rule_to_sarif(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": r["id"],
        "name": r["name"],
        "shortDescription": {"text": r["description"]},
        "fullDescription": {"text": r["description"]},
        "defaultConfiguration": {"level": _sarif_level(r["severity"])},
        "properties": {"severity": r["severity"], "tags": ["security", "mcp"]},
    }


def format_sarif(report: dict[str, Any]) -> str:
    """Format a mcpvade report as SARIF 2.1.0 JSON."""
    cmd = report.get("command")
    descriptors = [_rule_to_sarif(r) for r in RULES]
    if cmd == "diff":
        descriptors.append(_rule_to_sarif(DIFF_RULE))

    results: list[dict[str, Any]] = []
    if cmd == "diff":
        for c in report.get("changes", []):
            ev = truncate(f"{c['field']}: {c['before']} -> {c['after']}", 140)
            results.append(
                {
                    "ruleId": "MV-DIFF",
                    "level": _sarif_level(c["severity"]),
                    "message": {
                        "text": f"서버 '{c['server']}' 필드 '{c['field']}' {c['change']}"
                    },
                    "properties": {
                        "severity": c["severity"],
                        "field": c["field"],
                        "change": c["change"],
                        "flagged": c["flagged"],
                        "evidence": ev,
                    },
                }
            )
    elif cmd != "rules":
        for f in report.get("findings", []):
            src = str(f.get("source", ""))
            uri = re.sub(r":\d+$", "", src) if f.get("line") is not None else src
            results.append(
                {
                    "ruleId": f["rule_id"],
                    "level": _sarif_level(f["severity"]),
                    "message": {"text": f["message"]},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": max(1, f.get("line") or 1)},
                            }
                        }
                    ],
                    "properties": {
                        "severity": f["severity"],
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
                        "name": TOOL_NAME,
                        "version": VERSION,
                        "informationUri": "https://github.com/SKR6582/2027_oneday_project",
                        "rules": descriptors,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)


def emit(text: str, output_path: str | None) -> None:
    """Write formatted output to a file or print to stdout."""
    if output_path:
        Path(output_path).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


# ---------------------------------------------------------------------------
# 11. CLI
# ---------------------------------------------------------------------------


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Minimum severity threshold for non-zero exit (default: high)",
    )
    p.add_argument(
        "--output",
        default=None,
        help="Write output to file instead of stdout",
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for mcpvade."""
    parser = argparse.ArgumentParser(
        prog="mcpvade",
        description="MCP install deeplink and configuration security analyzer",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"mcpvade {VERSION}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_inspect = subparsers.add_parser("inspect", help="Inspect a deeplink or JSON config")
    p_inspect.add_argument("input", help="Deeplink URL, file path, or inline JSON")
    _add_common_flags(p_inspect)

    p_scan = subparsers.add_parser("scan", help="Scan a file or directory")
    p_scan.add_argument("path", help="Target file or directory path")
    _add_common_flags(p_scan)

    p_diff = subparsers.add_parser("diff", help="Compare two MCP config snapshots")
    p_diff.add_argument("before", help="Before JSON snapshot path")
    p_diff.add_argument("after", help="After JSON snapshot path")
    _add_common_flags(p_diff)

    p_rules = subparsers.add_parser("rules", help="List supported security rules")
    _add_common_flags(p_rules)

    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            report = inspect_input(args.input, fail_on=args.fail_on)
            exit_code = 1 if report["result"] == "FAIL" else 0
        elif args.command == "scan":
            report = scan_target(args.path, fail_on=args.fail_on)
            exit_code = 1 if report["result"] == "FAIL" else 0
        elif args.command == "diff":
            report = diff_reports(args.before, args.after, fail_on=args.fail_on)
            exit_code = (
                1
                if any(
                    c["flagged"] and _severity_fails(c["severity"], args.fail_on)
                    for c in report["changes"]
                )
                else 0
            )
        elif args.command == "rules":
            report = rules_report()
            exit_code = 0
        else:
            raise McpvadeError(f"unknown command: {args.command}")

        if args.format == "json":
            rendered = format_json(report)
        elif args.format == "sarif":
            rendered = format_sarif(report)
        else:
            rendered = format_text(report)

        emit(rendered, args.output)
        return exit_code
    except McpvadeError as exc:
        print(f"mcpvade: error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
