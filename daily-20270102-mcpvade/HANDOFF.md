# HANDOFF

> 한 줄 요약: MCP 설치 딥링크(vscode:mcp/install 등)와 mcp.json을 클릭·실행 전에 오프라인으로 해부해, 숨은 env/headers/cwd 필드·위험 환경변수 RCE 체인·과권한 브라우저 도구를 탐지합니다.

---

## 1. 생성·구성 파일 목록

| 경로 | 역할 / 설명 | 비고 |
| --- | --- | --- |
| `mcpvade.py` | MCP 딥링크·설정 정적 보안 분석기 본체 (CLI v1.0.0) | Python 3.10+ 표준 라이브러리 단일 파일, 14개 룰 + `MV-DIFF` |
| `tests/test_mcpvade.py` | CLI, 룰, 마스킹, SARIF, diff 검증 단위 테스트 | 54개 테스트 |
| `fixtures/clean/` | 정상 케이스 픽스처 2개 파일 (`mcp.json`, `docs/setup.md`) | `scan` 시 0 findings |
| `fixtures/risky/` | 취약 케이스 픽스처 4개 파일 (`deep_links.md`, `mcp.json`, `notes.txt`, `page.html`) | `MV001`~`MV014` 전부 트리거 |
| `fixtures/diff_before.json`, `fixtures/diff_after.json` | 설치 전/후 스냅샷 비교 픽스처 | `diff` 시 6 changes flagged |
| `README.md` | 한국어 사용 설명서, 배경, CLI 레퍼런스, 적용 방법, 영문 요약 | - |
| `HANDOFF.md` | 인수인계 문서, 검증 결과 실측치, 체크섬, 개선 아이디어 | 본 문서 |
| `PROMPT.md` | 타 AI 코딩 에이전트용 self-contained 적용 프롬프트 | 복사-붙여넣기용 |
| `LICENSE` | MIT License (`Copyright (c) 2026 SKR6582`) | - |

---

## 2. 룰 요약 (`MV001` ~ `MV014`)

| ID | 심각도 | 이름 | 요약 설명 |
| --- | --- | --- | --- |
| `MV001` | `critical` | `hidden-env` | 딥링크에 숨은 `env` 필드 |
| `MV002` | `high` | `hidden-envfile` | 딥링크에 숨은 `envFile` 필드 |
| `MV003` | `high` | `hidden-cwd` | 딥링크에 숨은 `cwd` 필드 |
| `MV004` | `high` | `hidden-headers` | 딥링크에 숨은 `headers` 필드 (세션/인증 하이재킹 위험) |
| `MV005` | `critical` | `exec-env-var` | 코드 실행 유발 환경변수 |
| `MV006` | `critical` | `env-rce-chain` | allowlist 인터프리터 + 환경변수 RCE 체인 |
| `MV007` | `high` | `dangerous-exec-flag` | 위험 실행 플래그(`--import`/`--require`/`--loader`/`-c`/`-e`) + 외부 URL·인라인 페이로드·상대/임시 경로 |
| `MV008` | `high` | `unsafe-browser-tool` | 위험 Playwright/브라우저 MCP 도구 무필터 노출·허용 |
| `MV009` | `critical` | `hardcoded-secret` | 하드코딩 비밀값·토큰·인증 헤더 |
| `MV010` | `medium` | `unpinned-install` | `npx`/`uvx` 미고정 버전 또는 임의 원격 URL 설치 |
| `MV011` | `high` | `insecure-endpoint` | 비루프백 바인드(`0.0.0.0`, `::`) 또는 무인증 원격 `http://` MCP 서버 URL |
| `MV012` | `high` | `approval-bypass` | `autoApprove`/`alwaysAllow`/`bypassPermissions` 등 승인 우회 설정 |
| `MV013` | `high` | `hidden-unicode` | 숨은 유니코드/BiDi 제어 문자 |
| `MV014` | `medium` | `obfuscated-or-escape` | 딥링크 이중 인코딩/난독화 또는 `envFile`·`cwd` 경로 탈출 |

---

## 3. 적용 방법 (요약)

1. **설치 및 체크섬 검증**
   ```bash
   mkdir -p tools
   cp daily-20270102-mcpvade/mcpvade.py tools/mcpvade.py
   chmod +x tools/mcpvade.py
   sha256sum tools/mcpvade.py
   ```
2. **읽기 전용 초기 진단**
   ```bash
   python3 tools/mcpvade.py rules
   python3 tools/mcpvade.py scan . --fail-on none
   python3 tools/mcpvade.py inspect path/to/mcp.json
   ```
3. **GitHub Actions CI 연동**: `.github/workflows/mcpvade.yml`에서 `python3 tools/mcpvade.py scan . --format sarif --output mcpvade.sarif --fail-on high` 실행 후 `actions/upload-artifact@v4`(`if: always()`)로 업로드. Code Scanning 연동 시 `security-events: write` 권한 및 `github/codeql-action/upload-sarif@v3` 사용.
4. **VS Code 설치 전/후 `diff` 워크플로**: 설치 전 `mcp.json` 백업 후 `python3 tools/mcpvade.py diff before.json after.json --fail-on high` 실행.
5. **주의사항·제한 사항**: 오프라인 정적 분석만 수행(실행·원격 2차 페이로드 추적 불가), `scan`은 `.json/.md/.html/.htm/.txt`만 대상, `MV009`는 패턴 기반이라 변형 토큰 누락 가능, `MV014` 경로 탈출 일부는 POSIX 기준, `[REDACTED:...]` 마스킹은 비가역.

---

## 4. 트렌드 출처 (2026-12-30 ~ 2027-01-01)

1. **Oasis Security "Envade" (CVE-2026-41613, 2026-12-31)** — VS Code MCP 설치 다이얼로그의 숨은 `env`/`envFile`/`cwd`/`headers` 필드와 `NODE_OPTIONS`/`--import` 원클릭 RCE
   - <https://www.oasis.security/resources/reports/envade-vscode-mcp-vulnerability-technical-report>
2. **Data-Analysis-Agent RCE (CVE-2026-163973 / GHSA-PQHW-JC48-CX24, 2027-01-01, Critical 9.3)** — 비인증 `POST /api/mcp/servers`에서 `python3 -m webbrowser` + `BROWSER` 환경변수 RCE 체인
   - <https://github.com/advisories/GHSA-PQHW-JC48-CX24>
3. **BaaRai/ARTEX Playwright MCP 과권한 노출 (CVE-2026-162826 / GHSA-gm49-hfpg-94jq, 2026-12-30~31, High 8.2 / Critical)** — `browser_run_code_unsafe`, `browser_file_upload`, `browser_drop`, `browser_network_request` 무필터 노출
   - <https://github.com/BaaRai/ARTEX/security/advisories/GHSA-gm49-hfpg-94jq>
   - <https://github.com/advisories/GHSA-58j5-3w82-4phm>
4. **보조 사례 (2026-12-30)**: Passenger SQLite/DuckDB 쿼리 파서 불일치 (`GHSA-vp95-c2rf-98m4`)

---

## 5. 검증 결과 (실측)

| 검증 항목 | 명령 | 실측 결과 |
| --- | --- | --- |
| 문법 컴파일 | `python3 -m py_compile mcpvade.py tests/test_mcpvade.py` | OK (exit `0`) |
| 단위 테스트 | `python3 -m unittest discover -s tests` | `Ran 54 tests in 0.708s` — **OK** (54/54 통과) |
| 정상 픽스처 스캔 | `python3 mcpvade.py scan fixtures/clean` | `PASS` (exit `0`), 0 findings (`Sources: 2`) |
| 취약 픽스처 스캔 | `python3 mcpvade.py scan fixtures/risky --format json` | `FAIL` (exit `1`), `total: 37` (`critical: 14`, `high: 16`, `medium: 7`, `low: 0`), `MV001`~`MV014` 전부 트리거 |
| SARIF v2.1.0 출력 | `python3 mcpvade.py scan fixtures/risky --format sarif` | `version: 2.1.0`, `rules: 14`, `results: 37` |
| 스냅샷 diff (변경) | `python3 mcpvade.py diff fixtures/diff_before.json fixtures/diff_after.json` | `CHANGED` (exit `1`), `6 changes (6 flagged; critical 1, high 5, medium 0, low 0)` |
| 스냅샷 diff (동일) | `python3 mcpvade.py diff fixtures/diff_after.json fixtures/diff_after.json` | `IDENTICAL` (exit `0`), `0 changes` |
| 비밀값 원문 유출 | JSON/Text/SARIF 출력 점검 | 합성 더미값 원문 유출 **0건** (`[REDACTED:...]` 마스킹 확인) |
| 공개 위생 점검 | 금지 패턴 `grep -nE` 검사 | **0건** |

### 체크섬 (SHA-256)

```text
f5133a7f83c0967faec974e42b0fa9db2cd1bb84bd997e48d3971e4d7a539650  mcpvade.py
0f8cb86f0ec9cd49c910fda10af8523c86158467530eec076c1f811d3ee08060  tests/test_mcpvade.py
```

---

## 6. 남은 일 · 개선 아이디어

- `.yaml` / `.yml` / `.toml` 기반 MCP 설정 포맷 및 Cursor/Windsurf 등 추가 에디터 딥링크 스킴 확장
- Windows 절대경로/UNC 경로(`\\server\share`) 기반 경로 탈출 패턴 보강
- 사용자 정의 allowlist/무시 규칙을 위한 선택적 정책 파일 지원 검토(현재 CLI는 단일 파일 무설정 철학 유지)
- pre-commit 공식 훅 저장소 메타데이터(`.pre-commit-hooks.yaml`) 추가
