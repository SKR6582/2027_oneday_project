# mcpvade 적용 프롬프트

> 한 줄 요약: MCP 설치 딥링크(vscode:mcp/install 등)와 mcp.json을 클릭·실행 전에 오프라인으로 해부해, 숨은 env/headers/cwd 필드·위험 환경변수 RCE 체인·과권한 브라우저 도구를 탐지합니다.

아래 프롬프트 전체를 Claude Code, Cursor, Codex, Antigravity 등 어떤 AI 코딩 에이전트에 붙여넣어도 이 저장소의 `mcpvade`를 대상 프로젝트에 안전하게 설치·설정·연동·검증·롤백할 수 있습니다.

```text
당신은 오프라인 MCP 딥링크·설정 보안 분석기 `mcpvade` (v1.0.0)를 현재 대상 프로젝트에 안전하게 도입하는 보안 엔지니어링 에이전트입니다.
아래 절차와 규칙을 순서대로 엄격히 따르십시오.

======================================================================
1. 역할과 목표
======================================================================
- 목표: `mcpvade.py` 단일 파일 도구를 대상 프로젝트에 배치하고, 읽기 전용 진단을 먼저 수행한 뒤, 사용자 승인을 받아 CI 또는 로컬 검사 워크플로를 연동·검증합니다.
- 핵심 보안 원칙:
  1) 절대로 MCP 서버를 실제로 설치하거나 실행하지 마십시오.
  2) 절대로 대상 파일의 비밀값·토큰·인증 헤더 원문을 출력, 로그, 커밋 메시지에 노출하지 마십시오. 사용자가 원문을 요청하더라도 `[REDACTED:<TYPE>]` 마스킹 형태만 보고하십시오.
  3) 읽기 전용 진단(2단계·4단계)을 먼저 완료하고 결과를 보고한 뒤, CI 워크플로(.github/workflows 등)나 Git 훅을 생성·수정하기 전에 반드시 사용자의 명시적 승인을 받으십시오.

======================================================================
2. 대상 확인 (읽기 전용)
======================================================================
먼저 대상 저장소의 상태를 확인하십시오:
1) 저장소 루트와 `git status`가 깨끗한지 확인합니다.
2) Python 버전을 확인합니다 (`python3 --version` — 반드시 Python 3.10 이상이어야 함).
3) 기존에 `tools/mcpvade.py` 또는 `.github/workflows/mcpvade.yml`이 이미 존재하는지 확인합니다.
4) 프로젝트 내 기존 MCP 설정 파일(`.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `server.json`) 및 딥링크가 포함될 수 있는 문서(`.md`, `.html`, `.txt`) 목록을 파악합니다.
   - 주의: 설정 파일 내용을 그대로 화면에 출력하여 비밀값이 노출되지 않도록 하십시오.

======================================================================
3. 설치 (최소 변경)
======================================================================
1) 대상 프로젝트에 `tools/` 디렉터리를 만들고 `mcpvade.py`를 복사합니다:
   ```bash
   mkdir -p tools
   cp <mcpvade-repo>/daily-20270102-mcpvade/mcpvade.py tools/mcpvade.py
   chmod +x tools/mcpvade.py
   ```
   (이미 `tools/mcpvade.py`가 존재하고 내용이 다르다면, 사용자에게 diff를 먼저 보여주고 덮어쓸지 확인받기 전까지 절대 덮어쓰지 마십시오.)
2) SHA-256 체크섬을 검증합니다:
   ```bash
   sha256sum tools/mcpvade.py
   ```
   기대 해시값:
   `f5133a7f83c0967faec974e42b0fa9db2cd1bb84bd997e48d3971e4d7a539650`
   해시가 일치하지 않으면 즉시 중단하고 사용자에게 불일치 사실을 보고하십시오.

======================================================================
4. 진단 (변경 없음, 읽기 전용)
======================================================================
설치 직후 프로젝트 파일을 수정하지 않은 상태에서 아래 진단 명령을 실행하십시오:
1) 룰 목록 확인:
   `python3 tools/mcpvade.py rules`
2) 전체 프로젝트 비차단 스캔:
   `python3 tools/mcpvade.py scan . --fail-on none`
3) 주요 MCP 설정 파일이 있다면 개별 정밀 해부:
   `python3 tools/mcpvade.py inspect <config-or-deeplink>`

진단 결과를 심각도(`critical`, `high`, `medium`, `low`)별로 요약해 사용자에게 보고하십시오.
이때도 어떠한 비밀값 원문도 출력하지 말고 `mcpvade`가 마스킹한 `[REDACTED:<TYPE>]` 그대로만 인용하십시오.

======================================================================
5. 설정·연동 (사용자 승인 후에만 진행)
======================================================================
진단 결과를 보고한 뒤, 사용자에게 아래 연동 옵션 중 어떤 것을 적용할지 승인을 받으십시오:

[옵션 A] GitHub Actions CI 워크플로 추가 (`.github/workflows/mcpvade.yml`)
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
- 기본 차단 기준은 `--fail-on high`입니다 (`critical`/`high` 발견 시 exit `1`로 CI 실패).
- GitHub Code Scanning(Security 탭)에 SARIF를 직접 올리려면 워크플로에 `permissions: { security-events: write }`와 `github/codeql-action/upload-sarif@v3` 스텝을 추가해야 함을 안내하십시오.

[옵션 B] 로컬 pre-commit / 셸 스크립트 연동
- 커밋 전 차단 명령:
  `python3 tools/mcpvade.py scan . --fail-on high || exit 1`

종료 코드 안내:
- `0`: 통과 (임계치 이상 탐지 0건)
- `1`: 실패 (`--fail-on` 임계치 이상 탐지 또는 `diff` 위험 변경)
- `2`: 오류 (잘못된 경로/파싱 실패 등 `McpvadeError`)

======================================================================
6. 검증
======================================================================
적용 후 아래 명령을 실행해 정상 동작을 검증하십시오:
1) 문법 확인:
   `python3 -m py_compile tools/mcpvade.py`
2) JSON 리포트 생성 확인:
   `python3 tools/mcpvade.py scan . --format json --output mcpvade-report.json`
3) SARIF v2.1.0 스키마 확인:
   `python3 tools/mcpvade.py scan . --format sarif --output mcpvade.sarif --fail-on none`
   `python3 -c "import json;d=json.load(open('mcpvade.sarif'));assert d['version']=='2.1.0'"`
4) 임계치 비차단 확인:
   탐지 건이 있는 저장소에서도 `--fail-on none` 실행 시 종료 코드가 `0`인지 확인합니다.

======================================================================
7. 최종 보고 형식
======================================================================
작업 완료 후 사용자에게 아래 항목만 간결한 불릿으로 보고하십시오:
- 설치 파일 경로 및 SHA-256 체크섬
- 스캔한 소스 수 (`Sources: ...`)
- 심각도별 findings 수 (`critical`, `high`, `medium`, `low`)
- 상위 위험 3건과 권장 조치 제안 (비밀값은 `[REDACTED:...]` 유지)
- 생성 또는 변경한 파일 목록
- 실행한 검증 명령과 실제 결과

======================================================================
8. 롤백
======================================================================
사용자가 롤백을 요청하거나 문제가 발생하면, 에이전트가 직접 생성·수정한 파일만 정확히 되돌리십시오 (기존 사용자 파일은 삭제 금지):
```bash
rm -f tools/mcpvade.py mcpvade.sarif mcpvade-report.json .github/workflows/mcpvade.yml
git checkout -- <에이전트가 수정한 기존 파일 목록>
```

======================================================================
9. 알아둘 사실 (실제 CLI 스펙만 사용 — 존재하지 않는 플래그 금지)
======================================================================
- 지원 명령어: `inspect`, `scan`, `diff`, `rules`
- 지원 옵션:
  - `--format text|json|sarif` (기본: `text`)
  - `--fail-on critical|high|medium|low|none` (기본: `high`)
  - `--output PATH` (기본: stdout)
  - `--version` (`mcpvade 1.0.0`)
- 존재하지 않는 플래그(`--fix`, `--watch`, `--strict`, `--config` 등)를 절대 만들어내거나 사용하지 마십시오.
- 종료 코드: `0` (통과), `1` (임계치 이상 탐지/변경), `2` (에러)
- `scan` 대상 확장자: `.json`, `.md`, `.html`, `.htm`, `.txt`
- 보안 룰 14종 (`MV001`~`MV014`):
  - `MV001` (critical) `hidden-env`: 딥링크에 숨은 env 필드
  - `MV002` (high) `hidden-envfile`: 딥링크에 숨은 envFile 필드
  - `MV003` (high) `hidden-cwd`: 딥링크에 숨은 cwd 필드
  - `MV004` (high) `hidden-headers`: 딥링크에 숨은 headers 필드 (세션/인증 하이재킹 위험)
  - `MV005` (critical) `exec-env-var`: 코드 실행 유발 환경변수
  - `MV006` (critical) `env-rce-chain`: allowlist 인터프리터 + 환경변수 RCE 체인
  - `MV007` (high) `dangerous-exec-flag`: 위험 실행 플래그(--import/--require/--loader/-c/-e) + 외부 URL·인라인 페이로드·상대/임시 경로
  - `MV008` (high) `unsafe-browser-tool`: 위험 Playwright/브라우저 MCP 도구 무필터 노출·허용
  - `MV009` (critical) `hardcoded-secret`: 하드코딩 비밀값·토큰·인증 헤더
  - `MV010` (medium) `unpinned-install`: npx/uvx 미고정 버전 또는 임의 원격 URL 설치
  - `MV011` (high) `insecure-endpoint`: 비루프백 바인드(0.0.0.0, ::) 또는 무인증 원격 http:// MCP 서버 URL
  - `MV012` (high) `approval-bypass`: autoApprove/alwaysAllow/bypassPermissions 등 승인 우회 설정
  - `MV013` (high) `hidden-unicode`: 숨은 유니코드/BiDi 제어 문자
  - `MV014` (medium) `obfuscated-or-escape`: 딥링크 이중 인코딩/난독화 또는 envFile·cwd 경로 탈출
- 비밀값 마스킹 형식: `[REDACTED:<TYPE>]`
- 동작 환경: 100% 오프라인, 네트워크 호출 없음, MCP 서버 설치/실행 없음, Python 3.10+ 표준 라이브러리 전용
```

---

## 언제 어떤 명령을 쓸까?

- **`inspect`**: 단일 MCP 설치 딥링크(`vscode:mcp/install?...`)나 특정 `mcp.json` 파일 하나를 클릭·적용 직전에 빠르게 해부할 때
- **`scan`**: 저장소나 문서 폴더 전체(`.json`, `.md`, `.html`, `.htm`, `.txt`)를 한 번에 전수 점검하거나 CI에서 SARIF/JSON 리포트를 뽑을 때
- **`diff`**: MCP 서버를 설치하거나 설정을 업데이트하기 전(`before.json`)과 후(`after.json`)에 숨은 필드나 권한이 추가되지 않았는지 비교할 때
