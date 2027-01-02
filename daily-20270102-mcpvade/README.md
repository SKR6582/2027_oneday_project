# mcpvade

> 한 줄 요약: MCP 설치 딥링크(vscode:mcp/install 등)와 mcp.json을 클릭·실행 전에 오프라인으로 해부해, 숨은 env/headers/cwd 필드·위험 환경변수 RCE 체인·과권한 브라우저 도구를 탐지합니다.

`mcpvade`는 MCP(Model Context Protocol) 서버 설치 딥링크와 설정 파일(`mcp.json` 등)을 실제로 설치·실행하지 않고 오프라인에서 정적으로 해부하여 숨겨진 필드, 위험 환경변수 RCE 체인, 과권한 브라우저 도구, 하드코딩된 비밀값 등을 탐지하는 단일 파일 Python CLI 보안 분석기입니다.

---

## 배경 (2026-12-30 ~ 2027-01-01 보안 트렌드)

최근 MCP 생태계에서 설치 딥링크와 설정/런타임 구성을 악용한 치명적 취약점이 연달아 공개되었습니다.

1. **Oasis Security "Envade" (CVE-2026-41613, 2026-12-31)**
   - VS Code MCP 설치 다이얼로그 미리보기에는 일부 필드만 노출되는 반면, 딥링크 페이로드에 포함된 숨은 `env` / `envFile` / `cwd` / `headers` 필드는 사용자에게 충분히 보이지 않은 채 설정에 조용히 저장됩니다.
   - `NODE_OPTIONS` / `--import` 등과 결합할 경우 원클릭 원격 코드 실행(RCE)으로 이어질 수 있습니다.
   - 출처: <https://www.oasis.security/resources/reports/envade-vscode-mcp-vulnerability-technical-report>

2. **Data-Analysis-Agent RCE (CVE-2026-163973 / GHSA-PQHW-JC48-CX24, 2027-01-01, Critical 9.3)**
   - Data-Analysis-Agent 1.7.2 미만 버전의 비인증 `POST /api/mcp/servers` 엔드포인트에서 allowlist에 등록된 인터프리터(`python3 -m webbrowser` 등)와 악성 `BROWSER` 환경변수를 조합해 임의 셸 명령 실행이 가능했습니다.
   - 출처: <https://github.com/advisories/GHSA-PQHW-JC48-CX24>

3. **BaaRai/ARTEX 공유 브라우저 Playwright MCP 과권한 노출 (CVE-2026-162826 / GHSA-gm49-hfpg-94jq, 2026-12-30~31, High 8.2 / Critical)**
   - BaaRai/ARTEX 0.7.2 이하의 공유 브라우저 Playwright MCP가 `browser_run_code_unsafe`, `browser_file_upload`, `browser_drop`, `browser_network_request` 등 위험 도구를 필터링 없이 노출·허용해 파일 유출 및 임의 코드 실행 위험을 초래했습니다.
   - 출처: <https://github.com/BaaRai/ARTEX/security/advisories/GHSA-gm49-hfpg-94jq> , <https://github.com/advisories/GHSA-58j5-3w82-4phm>
   - 보조 사례: Passenger SQLite/DuckDB 쿼리 파서 불일치 (`GHSA-vp95-c2rf-98m4`, 2026-12-30)

---

## 주요 특징

- **단일 파일·제로 의존성**: Python 3.10+ 표준 라이브러리만 사용하는 단일 파일(`mcpvade.py`), 외부 패키지 의존성 0개
- **100% 오프라인·결정론적**: 네트워크 호출이나 MCP 서버 실행 없이 정적 분석만 수행하며 동일한 입력에 항상 동일한 결과를 출력
- **14개 보안 룰 (`MV001`~`MV014`)**: 숨은 딥링크 필드, RCE 환경변수 체인, 과권한 브라우저 도구, 승인 우회, BiDi 유니코드 트릭, 이중 인코딩/경로 탈출 탐지
- **다양한 출력 형식**: `text`, `json`, `sarif` (SARIF v2.1.0, GitHub Code Scanning 호환)
- **비밀값 자동 마스킹**: 탐지된 비밀값·인증 헤더 원문을 출력에 남기지 않고 `[REDACTED:<TYPE>]` 형태로 마스킹
- **CI 친화적 종료 코드**: `0` (통과), `1` (임계치 이상 탐지 또는 `diff` 위험 변경), `2` (입력 오류/실행 에러)

---

## 설치 (파일 하나 복사)

별도 패키지 설치 없이 `mcpvade.py` 파일 하나만 대상 프로젝트로 복사하면 됩니다.

```bash
mkdir -p tools
cp daily-20270102-mcpvade/mcpvade.py tools/mcpvade.py
chmod +x tools/mcpvade.py
```

체크섬으로 파일 무결성을 확인하세요.

```bash
sha256sum tools/mcpvade.py
```

기대 SHA-256 (`mcpvade.py` v1.0.0):

```text
f5133a7f83c0967faec974e42b0fa9db2cd1bb84bd997e48d3971e4d7a539650  tools/mcpvade.py
```

---

## 빠른 시작

```bash
# 1. 지원 룰 목록 확인
python3 mcpvade.py rules

# 2. VS Code MCP 설치 딥링크 해부 (단일 딥링크)
python3 mcpvade.py inspect '<vscode deeplink>'

# 3. mcp.json 설정 파일 검사
python3 mcpvade.py inspect path/to/mcp.json

# 4. 디렉터리 전체 스캔 (.json, .md, .html, .htm, .txt)
python3 mcpvade.py scan fixtures/clean

# 5. JSON 리포트 파일로 저장
python3 mcpvade.py scan fixtures/risky --format json --output report.json

# 6. SARIF v2.1.0 리포트 생성
python3 mcpvade.py scan fixtures/risky --format sarif > mcpvade.sarif

# 7. 설치 전/후 mcp.json 스냅샷 비교
python3 mcpvade.py diff before.json after.json --fail-on high
```

---

## CLI 레퍼런스

### 명령어

| 명령어 | 인자 | 설명 |
| --- | --- | --- |
| `inspect` | `<input>` | 딥링크 URL(`vscode:mcp/install?...` 등), JSON 파일 경로 또는 인라인 JSON 문자열을 정적 해부 |
| `scan` | `<path>` | 단일 파일 또는 디렉터리(`.json`, `.md`, `.html`, `.htm`, `.txt`)를 재귀 스캔 |
| `diff` | `<before> <after>` | 설치 전/후 두 JSON 설정 스냅샷을 비교해 추가·변경된 민감 필드 탐지 (`MV-DIFF`) |
| `rules` | 없음 | 지원하는 14개 보안 룰(`MV001`~`MV014`) 목록 출력 |

### 공통 옵션

| 옵션 | 허용 값 | 기본값 | 설명 |
| --- | --- | --- | --- |
| `--format` | `text` \| `json` \| `sarif` | `text` | 출력 형식 지정 (`sarif`는 v2.1.0 스키마) |
| `--fail-on` | `critical` \| `high` \| `medium` \| `low` \| `none` | `high` | 지정 심각도 이상 발견 시 종료 코드 `1` 반환 (`none`은 항상 `0`) |
| `--output` | `PATH` | stdout | 결과를 지정 파일 경로에 저장 |
| `--version` | - | - | 도구 버전(`mcpvade 1.0.0`) 출력 후 종료 |

### 종료 코드

| 종료 코드 | 의미 |
| --- | --- |
| `0` | 통과 (`--fail-on` 기준 이상 탐지 0건, `rules` 실행, 또는 `diff` 위험 변경 없음) |
| `1` | 실패 (`--fail-on` 임계치 이상의 보안 이슈 탐지 또는 `diff`에서 임계치 이상 변경 탐지) |
| `2` | 오류 (잘못된 파일 경로, JSON 파싱 실패, 알 수 없는 입력 등 `McpvadeError`) |

---

## 보안 룰 (`MV001` ~ `MV014`)

`python3 mcpvade.py rules` 실행 결과 기준입니다.

| ID | 심각도 | 이름 | 설명 |
| --- | --- | --- | --- |
| `MV001` | `critical` | `hidden-env` | 딥링크에 숨은 env 필드 |
| `MV002` | `high` | `hidden-envfile` | 딥링크에 숨은 envFile 필드 |
| `MV003` | `high` | `hidden-cwd` | 딥링크에 숨은 cwd 필드 |
| `MV004` | `high` | `hidden-headers` | 딥링크에 숨은 headers 필드 (세션/인증 하이재킹 위험) |
| `MV005` | `critical` | `exec-env-var` | 코드 실행 유발 환경변수 |
| `MV006` | `critical` | `env-rce-chain` | allowlist 인터프리터 + 환경변수 RCE 체인 |
| `MV007` | `high` | `dangerous-exec-flag` | 위험 실행 플래그(--import/--require/--loader/-c/-e) + 외부 URL·인라인 페이로드·상대/임시 경로 |
| `MV008` | `high` | `unsafe-browser-tool` | 위험 Playwright/브라우저 MCP 도구 무필터 노출·허용 |
| `MV009` | `critical` | `hardcoded-secret` | 하드코딩 비밀값·토큰·인증 헤더 |
| `MV010` | `medium` | `unpinned-install` | npx/uvx 미고정 버전 또는 임의 원격 URL 설치 |
| `MV011` | `high` | `insecure-endpoint` | 비루프백 바인드(0.0.0.0, ::) 또는 무인증 원격 http:// MCP 서버 URL |
| `MV012` | `high` | `approval-bypass` | autoApprove/alwaysAllow/bypassPermissions 등 승인 우회 설정 |
| `MV013` | `high` | `hidden-unicode` | 숨은 유니코드/BiDi 제어 문자 |
| `MV014` | `medium` | `obfuscated-or-escape` | 딥링크 이중 인코딩/난독화 또는 envFile·cwd 경로 탈출 |

> 참고: `diff` 명령에서는 추가/변경된 민감 필드에 대해 `MV-DIFF` (`snapshot-drift`, 기본 심각도 `high`, `NODE_OPTIONS` 등 실행 환경변수 추가는 `critical`)를 보고합니다.

---

## 픽스처 및 테스트 검증 결과

실제 실행 기준 측정값입니다.

| 대상 / 명령 | 결과 | 세부 내용 |
| --- | --- | --- |
| `python3 mcpvade.py scan fixtures/clean` | `PASS` (exit `0`) | 0 findings (`Sources: 2`, deeplinks 1, configs 1) |
| `python3 mcpvade.py scan fixtures/risky --format json` | `FAIL` (exit `1`) | 총 37 findings (`critical: 14`, `high: 16`, `medium: 7`, `low: 0`), `MV001`~`MV014` 14개 룰 전부 트리거 |
| `python3 mcpvade.py scan fixtures/risky --format sarif` | 성공 | SARIF v2.1.0, `rules: 14`, `results: 37` |
| `python3 mcpvade.py diff fixtures/diff_before.json fixtures/diff_after.json` | `CHANGED` (exit `1`) | 6 changes flagged (`critical: 1`, `high: 5`, `medium: 0`, `low: 0`) |
| `python3 mcpvade.py diff fixtures/diff_after.json fixtures/diff_after.json` | `IDENTICAL` (exit `0`) | 0 changes |
| 비밀값 마스킹 확인 | 원문 유출 0건 | 픽스처의 합성 더미값 원문이 출력/리포트에 노출되지 않고 `[REDACTED:...]`로 마스킹됨 |
| `python3 -m unittest discover -s tests` | `OK` | 54개 단위 테스트 전부 통과 (`Ran 54 tests`) |

---

## 적용 방법

### 0) 준비물

- Python 3.10 이상 (`python3 --version`으로 확인)
- 추가 pip 패키지 불필요

### 1) 파일 하나 복사 및 체크섬 확인

```bash
mkdir -p tools
cp daily-20270102-mcpvade/mcpvade.py tools/mcpvade.py
chmod +x tools/mcpvade.py
sha256sum tools/mcpvade.py
# 출력이 f5133a7f83c0967faec974e42b0fa9db2cd1bb84bd997e48d3971e4d7a539650 인지 확인
```

### 2) 오늘의 딥링크·설정 먼저 읽기 전용 진단

설정이나 CI를 수정하기 전에 먼저 비차단(`--fail-on none`)으로 현재 상태를 점검합니다.

```bash
python3 tools/mcpvade.py inspect '<deeplink-or-mcp.json>'
python3 tools/mcpvade.py scan . --fail-on none
```

### 3) 차단 기준(Threshold) 정하기

- 기본값 `--fail-on high`: `high` 및 `critical` 탐지 시 종료 코드 `1` 반환 (로컬 검증 및 CI 권장 기본값).
- 엄격 모드 `--fail-on medium`: 미고정 버전(`MV010`)과 경로 탈출/이중 인코딩(`MV014`)까지 차단.
- 진단 전용 `--fail-on none`: 리포트만 생성하고 항상 종료 코드 `0` 반환.

### 4) GitHub Actions CI 연동 예시

`.github/workflows/mcpvade.yml`:

```yaml
name: mcpvade

on:
  push:
    branches: [main]
  pull_request:

jobs:
  mcp-security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run mcpvade scan
        run: python3 tools/mcpvade.py scan . --format sarif --output mcpvade.sarif --fail-on high

      - name: Upload SARIF artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: mcpvade-sarif
          path: mcpvade.sarif
```

> 참고:
> - `scan` 명령은 `.json`, `.md`, `.html`, `.htm`, `.txt` 확장자 파일만 검사합니다.
> - 생성된 `mcpvade.sarif`를 GitHub Security 탭(Code Scanning)에 직접 업로드하려면 워크플로에 `permissions: { security-events: write }`를 추가하고 `github/codeql-action/upload-sarif@v3` 스텝을 연결하세요.

### 5) 기존 프로젝트에 붙이기 (로컬 스크립트 / pre-commit 래퍼)

로컬 pre-commit 훅 또는 셸 래퍼 스크립트에 아래 한 줄을 추가해 커밋 전 위험한 MCP 설정 유입을 막을 수 있습니다.

```bash
python3 tools/mcpvade.py scan . --fail-on high || exit 1
```

VS Code 사용자라면 `.vscode/tasks.json`에 `python3 tools/mcpvade.py scan . --fail-on high` 태스크를 등록해 단축키로 실행할 수 있습니다.

### 6) MCP 설치 전/후 `diff` 워크플로

에디터에서 새 MCP 서버를 설치하기 전후로 설정 파일 스냅샷을 비교하면 몰래 추가된 `env`, `envFile`, `cwd`, `headers`를 즉시 잡을 수 있습니다.

```bash
# 1. 설치 전: 사용 중인 mcp.json 백업 (예: 프로젝트 .vscode/mcp.json 또는 에디터 설정 디렉터리 내 mcp.json)
cp path/to/mcp.json /tmp/mcp_before.json

# 2. MCP 설치 진행 후 비교
python3 tools/mcpvade.py diff /tmp/mcp_before.json path/to/mcp.json --fail-on high
```

### 7) AI 코딩 에이전트에 적용 맡기기

이 저장소의 [`PROMPT.md`](./PROMPT.md) 본문을 Claude Code, Cursor, Codex, Antigravity 등 AI 코딩 에이전트에 그대로 붙여넣으면 대상 프로젝트 점검, 설치, 읽기 전용 진단, CI 연동, 검증까지 안전하게 수행하도록 안내할 수 있습니다.

### 8) 롤백

도입을 되돌리려면 복사한 도구, CI 워크플로, 생성된 리포트 파일만 삭제하면 됩니다.

```bash
rm -f tools/mcpvade.py mcpvade.sarif mcpvade-report.json .github/workflows/mcpvade.yml
```

---

## 주의사항 및 제한 사항

- **오프라인 정적 분석 전용**: MCP 서버를 실제로 설치하거나 실행하지 않으므로, 원격 서버가 런타임에 내려받는 2차 페이로드나 동적 동작은 추적하지 못합니다.
- **미리보기 노출 필드 가정**: 딥링크의 숨은 필드(`MV001`~`MV004`) 판정은 VS Code MCP 설치 다이얼로그 미리보기 동작을 기준으로 하며, 에디터 버전이나 클라이언트에 따라 실제 UI 노출 범위가 다를 수 있습니다.
- **스캔 대상 확장자 제한**: `scan`은 `.json`, `.md`, `.html`, `.htm`, `.txt` 파일만 탐색합니다(`.yaml`, `.toml`, 바이너리 파일 등은 제외).
- **난독화·변형 한계**: `MV014`가 이중 퍼센트 인코딩 등 기본적인 난독화를 탐지하지만, 다층 암호화나 복잡한 난독화 페이로드까지는 해독하지 못합니다.
- **패턴 기반 비밀값 탐지 (`MV009`)**: 알려진 토큰/키 형태와 민감 키 이름 기반 패턴을 사용하므로, 비정형 커스텀 토큰은 누락될 수 있습니다.
- **마스킹 불가역성**: 출력의 `[REDACTED:<TYPE>]` 마스킹은 원문을 복원할 수 없도록 비가역 치환됩니다.
- **경로 판정 기준**: `envFile`/`cwd` 경로 탈출(`MV014`) 일부 패턴은 POSIX 경로 표기(`/`, `..`, `~`)를 기준으로 판정합니다.
- **SARIF 스키마**: `--format sarif`는 SARIF v2.1.0 스키마를 따릅니다.

---

## 프로젝트 구조

```text
.
├── mcpvade.py              # 단일 파일 CLI 분석기 (v1.0.0)
├── tests/
│   └── test_mcpvade.py     # 단위 테스트 (54 tests)
├── fixtures/
│   ├── clean/              # 정상 샘플 (mcp.json, docs/setup.md)
│   ├── risky/              # 취약 샘플 (deep_links.md, mcp.json, notes.txt, page.html)
│   ├── diff_before.json    # diff 비교용 설치 전 스냅샷
│   └── diff_after.json     # diff 비교용 설치 후 스냅샷
├── README.md
├── HANDOFF.md
├── PROMPT.md
└── LICENSE
```

---

## English Summary

`mcpvade` is a zero-dependency, single-file Python 3.10+ CLI security analyzer that inspects MCP install deeplinks (such as `vscode:mcp/install?...`) and `mcp.json` configurations offline before clicking or executing them. It detects hidden deeplink fields (`env`, `envFile`, `cwd`, `headers`), environment-variable RCE chains (e.g. `NODE_OPTIONS`, `BROWSER`), unsafe Playwright/browser MCP tools, hardcoded secrets (automatically masked as `[REDACTED:<TYPE>]`), approval bypass flags, hidden BiDi Unicode characters, and double-encoded or path-escaping payloads across 14 rules (`MV001`–`MV014`), supporting `text`, `json`, and `sarif` (v2.1.0) outputs.
