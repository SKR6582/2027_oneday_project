# agentlint

> 한 줄 요약: AI 코딩 에이전트 아티팩트(`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.mcp.json` 등)의 하드코딩 비밀값·취약 MCP 설정·토큰 예산 초과·규칙 충돌을 오프라인에서 잡아내는 Python 표준 라이브러리 단일 파일 린터 CLI

AI 코딩 에이전트 아티팩트(`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`, `SKILL.md`, `.mcp.json`, `server.json` 등)를 오프라인에서 결정론적으로 점검하는 정적 보안·품질 린터입니다. Python 3.10+ 표준 라이브러리만으로 동작하는 단일 파일 CLI(`agentlint.py`)로, 네트워크 통신이나 외부 패키지 없이 동일한 입력에 대해 항상 같은 결과를 반환합니다.

## 왜 만들었나

최근 오픈소스 저장소에서 AI 에이전트 설정과 스킬 파일이 빠르게 확산되면서 보안·일관성·컨텍스트 비용 문제가 함께 커지고 있습니다.

1. **에이전트 아티팩트의 주류화** — *State of GitHub Trending 2026* (Developers Digest, 2026-12-29, [원문](https://www.developersdigest.tech/blog/state-of-github-trending-2026-natural-language-and-agent-skills))에 따르면 분석 대상 388개 저장소 중 68.6%(266개)가 에이전트 아티팩트를 포함하며(`AGENTS.md` 53.1%, `SKILL.md` 45.1%, `CLAUDE.md` 34.3%, MCP 매니페스트 13.9%), `SKILL.md` 채택률은 43.9%에서 58.0%로 상승했고 커밋의 13.8%에 AI `Co-Authored-By:` 트레일러가 포함되었습니다.
2. **MCP 서버 보안 취약점 지속** — UI-TARS MCP 서버 후속 분석(CVE-2026-150238·GHSA-h392-jwjc-v348, Corgea 2026-12-31 업데이트, [원문](https://corgea.com/research/ui-tars-agent-infra-mcp-server-unauthenticated-rce-cve-2026-81735-december-2026))에서 `mcp-http-server` 1.2.5 및 `@agent-infra/*` 1.2.30에서도 Host 검증 부재, 경로 접두사 우회, 심볼릭 링크 탈출 취약점이 미수정 상태로 확인되었습니다.
3. **멀티 에이전트 공존과 규칙 비대화** — 2026년 GitHub 스타 상위 10개 프로젝트가 모두 AI 에이전트 관련 저장소로 집계되는 가운데(The New Stack 2026-12-31 [원문](https://thenewstack.io/github-stars-ai-agents/), SteadyVane 2026-12-30 [원문](https://steadyvane.com/standings/2026-12-30/)), 여러 에이전트 지침 파일이 한 저장소에 공존하면서 중복 문단, 상충 규칙, 토큰 예산 초과가 빈번해졌습니다.

## 설치

Python 3.10 이상이 필요합니다. 별도 의존성 설치 없이 오프라인으로 바로 실행할 수 있습니다.

```bash
# A. 이 폴더에서 바로 실행
chmod +x agentlint.py
./agentlint.py --version          # agentlint 1.0.0

# B. 공개 저장소에서 파일 하나만 내려받기
curl -fsSL https://raw.githubusercontent.com/SKR6582/2027_oneday_project/main/daily-20270101-agentlint/agentlint.py -o agentlint.py
python3 agentlint.py --version
```

## 적용 방법

기존 저장소에 `agentlint`를 붙이는 순서입니다. 모든 단계는 `agentlint.py` 파일 하나만 추가하는 것을 기본으로 하며, 기존 파일은 원하지 않는 한 건드리지 않습니다.

### 0단계 — 준비물 확인

- Python 3.10 이상 (`python3 --version`) — 외부 패키지 설치 없음
- 아래 명령은 모두 **대상 저장소 루트**에서 실행합니다.

### 1단계 — 설치 (파일 하나 복사)

```bash
mkdir -p tools
curl -fsSL https://raw.githubusercontent.com/SKR6582/2027_oneday_project/main/daily-20270101-agentlint/agentlint.py -o tools/agentlint.py
python3 tools/agentlint.py --version   # agentlint 1.0.0
```

- 이 저장소를 이미 클론했다면 `cp daily-20270101-agentlint/agentlint.py tools/agentlint.py` 로 복사해도 됩니다.
- `tools/` 대신 원하는 경로(예: `scripts/agentlint.py`)를 써도 됩니다. 아래 예시는 `tools/agentlint.py` 기준입니다.

### 2단계 — 현재 상태 진단 (읽기 전용)

```bash
# 아티팩트 분포·추정 토큰·최근 커밋의 Co-Authored-By 비율 요약
python3 tools/agentlint.py map . --format markdown

# 모든 규칙을 낮은 심각도까지 전부 출력 (발견이 있어도 실패하지 않음)
python3 tools/agentlint.py scan . --fail-on none

# 내장 규칙 14개 목록
python3 tools/agentlint.py rules
```

`scan`·`map`·`rules`·`init --dry-run`은 대상 파일을 읽기만 하고 아무것도 바꾸지 않습니다.

### 3단계 — 기준 정하기 (실패 임계값·토큰 예산)

- `--fail-on critical|high|medium|low|none` (기본 `high`): 이 심각도 이상의 발견이 있으면 종료 코드 `1`
- `--max-tokens N` (기본 `4000`, 1 이상의 정수): 단일 아티팩트 토큰 예산. 저장소 전체 예산은 `N × 3` (`AL003`/`AL004`)

처음 도입할 때는 CI를 막지 않도록 현재 결과를 먼저 확인하고, 기존 지적을 정리한 뒤 임계값을 조여 가는 것을 권장합니다.

```bash
python3 tools/agentlint.py scan . --fail-on high; echo "exit=$?"
```

### 4단계 — (선택) `AGENTS.md` 초안 만들기

`AGENTS.md`가 없다면 저장소 구조를 감지해 초안을 만들 수 있습니다. 먼저 `--dry-run`으로 내용을 확인하고, 기존 파일이 없을 때만 `--write`로 저장합니다.

```bash
python3 tools/agentlint.py init . --dry-run                      # 미리 보기 (기본 동작)
python3 tools/agentlint.py init . --write                        # ./AGENTS.md 생성
python3 tools/agentlint.py init . --out docs/AGENTS.md --write   # 다른 경로 (docs/ 가 이미 있어야 함)
```

- 대상 파일이 이미 있으면 덮어쓰지 않고 종료 코드 `2`로 중단합니다.
- `--write`와 `--dry-run`을 함께 주면 오류(종료 코드 `2`)입니다.
- 초안은 뼈대일 뿐이므로 사람이 검토해 저장소의 실제 규칙으로 다듬어야 합니다.

### 5단계 — GitHub Actions CI에 붙이기

기존 워크플로를 고치지 말고 `.github/workflows/agentlint.yml` **새 파일**로 추가합니다.

```yaml
name: agentlint

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  agentlint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Scan (fails on HIGH or CRITICAL)
        run: python3 tools/agentlint.py scan . --fail-on high --format text
      - name: Build SARIF report (always)
        if: always()
        run: python3 tools/agentlint.py scan . --fail-on none --format sarif > agentlint.sarif
      - name: Upload SARIF artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: agentlint-sarif
          path: agentlint.sarif
```

- 첫 스캔 단계가 `FAIL`이면 종료 코드 `1`로 잡이 실패하고, SARIF 리포트는 `if: always()` 덕분에 그래도 아티팩트로 남습니다.
- `--fail-on none`은 발견이 있어도 종료 코드 `0`(`WARN`)이라 리포트 생성 단계가 잡을 실패시키지 않습니다. 잘못된 인자·없는 경로 같은 CLI 오류만 종료 코드 `2`로 실패합니다.
- SARIF를 GitHub Code Scanning에 올리려면 `github/codeql-action/upload-sarif` 단계와 `security-events: write` 권한이 필요하며, Code Scanning이 활성화된 저장소에서만 동작합니다(비공개 저장소는 플랜에 따라 제한).
- 다른 CI를 쓴다면 같은 명령 한 줄(`python3 tools/agentlint.py scan . --fail-on high`)을 추가하면 됩니다.

### 6단계 — pre-commit 훅에 붙이기

**방법 A: `pre-commit` 프레임워크** — `.pre-commit-config.yaml`에 로컬 훅으로 추가

```yaml
repos:
  - repo: local
    hooks:
      - id: agentlint
        name: agentlint (AI agent artifacts)
        entry: python3 tools/agentlint.py scan . --fail-on high
        language: system
        pass_filenames: false
        always_run: true
```

**방법 B: 순수 git 훅** — `.git/hooks/pre-commit` 파일을 만들고 실행 권한 부여

```bash
cat > .git/hooks/pre-commit <<'EOF'
#!/bin/sh
python3 tools/agentlint.py scan . --fail-on high || exit 1
EOF
chmod +x .git/hooks/pre-commit
```

- `agentlint`는 전달된 파일 목록이 아니라 저장소 루트 디렉터리 전체를 스캔하므로 `pass_filenames: false`·`always_run: true`로 매번 전체를 검사합니다.
- `.git/hooks/`는 버전 관리되지 않으므로 클론할 때마다 따로 설치해야 합니다. 팀 공유는 방법 A를 권장합니다.

### 7단계 — AI 코딩 에이전트에게 맡기기

이 폴더의 [`PROMPT.md`](PROMPT.md)를 Claude Code, Cursor, Codex, Antigravity 등 사용 중인 에이전트에 그대로 붙여 넣으면, 에이전트가 대상 저장소를 먼저 살펴본 뒤 최소 변경으로 설치·검증하고, CI/훅 연결은 결과를 보고한 뒤에만 진행하며, 변경 요약과 롤백 명령까지 알려 줍니다.

### 적용 후 되돌리기 (롤백)

`agentlint`는 파일을 새로 추가하기만 하므로 아래만 지우면 원래 상태로 돌아갑니다.

```bash
rm -f tools/agentlint.py
rm -f .github/workflows/agentlint.yml     # CI 단계를 추가했다면
rm -f .git/hooks/pre-commit               # git 훅을 추가했다면
git checkout -- .pre-commit-config.yaml   # pre-commit 설정을 수정했다면
# init --write로 만든 AGENTS.md는 내용을 확인한 뒤에만 삭제
```

### 주의사항·제한

- `scan`은 **아티팩트 이름으로만** 파일을 분류합니다: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.cursor/rules/*`, `.github/copilot-instructions.md`, `mcp.json`, `.mcp.json`, `server.json`. 이름이 다른 파일을 단일 파일로 넘기면 0건 `PASS`로 조용히 지나가므로 **항상 저장소 루트 디렉터리를 지정**하세요.
- 자동으로 건너뛰는 디렉터리: `.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `dist`, `build`, `.tox`, `.mypy_cache`, `.pytest_cache`, `coverage`. 별도의 ignore 파일이나 인라인 억제 주석은 없습니다.
- 심볼릭 링크는 따라가지 않으며, 저장소 루트 밖을 가리키는 링크는 `AL014`로 보고합니다. UTF-8로 읽을 수 없는 바이너리 파일은 건너뜁니다.
- **자동 수정 기능은 없습니다.** `init --write`만 파일을 하나 새로 만들고 나머지는 읽기 전용입니다.
- `init --write`는 기존 파일을 절대 덮어쓰지 않습니다(종료 코드 `2`). 기존 `AGENTS.md`가 있으면 `--out`으로 새 경로를 주거나 직접 편집하세요.
- `map`의 `Co-Authored-By` 통계는 대상이 git 저장소이고 `git`이 있을 때만 로컬 `git log`에서 읽습니다. 아니면 오류 없이 건너뜁니다(`--git-commits` 기본 `100`, `0`이면 생략).
- 토큰 수는 `bytes // 4` 근사치라 모델별 실제 토크나이저와 다릅니다.
- `AL010` 비밀값 탐지, `AL002` 참조 검사, `AL013` 상충 규칙은 정규식·휴리스틱이므로 오탐·미탐이 있을 수 있습니다. CI를 막기 전에 `--fail-on none`으로 결과를 먼저 눈으로 확인하세요.
- 민감값은 모든 출력에서 `[REDACTED:<TYPE>]`로 마스킹되지만, `agentlint.sarif` 같은 리포트 파일도 저장소나 CI 아티팩트에 남으므로 접근 범위를 확인하세요.
- 종료 코드: `0` 정상(`PASS` 또는 임계값 미만 `WARN`), `1` `FAIL`, `2` CLI 오류(없는 경로, 잘못된 인자, 덮어쓰기 거부 등).

## 사용법

```bash
# 1. 저장소 또는 단일 아티팩트 스캔
./agentlint.py scan .
./agentlint.py scan fixtures/risky --fail-on low --format json
./agentlint.py scan fixtures/risky --format sarif > results.sarif
./agentlint.py scan fixtures/clean --max-tokens 4000 --format markdown

# 2. 아티팩트 분포·토큰·로컬 git Co-Authored-By 통계 요약
./agentlint.py map .
./agentlint.py map . --format json --git-commits 100

# 3. 저장소 현황을 반영한 AGENTS.md 초안 생성
./agentlint.py init . --dry-run
./agentlint.py init . --write --out AGENTS.md

# 4. 내장 규칙 14개 목록 조회
./agentlint.py rules
./agentlint.py rules --format json
```

- **토큰 추정 방식**: 모든 토큰 수치는 외부 토크나이저 없이 UTF-8 바이트 수를 4로 나눈 정수 몫(`bytes // 4`)으로 추정합니다. 저장소 전체 기본 예산은 `max_tokens * 3`(기본 `4000 * 3 = 12000`)입니다.
- **종료 코드**:
  - `0`: 정상 완료(`PASS` 또는 `--fail-on` 기준 미만 발견으로 `WARN`)
  - `1`: `scan`에서 `--fail-on` 임계값 이상 심각도의 문제가 발견됨(`FAIL`)
  - `2`: 잘못된 인자, 존재하지 않는 경로, 지원하지 않는 형식, 기존 파일 덮어쓰기 거부 등 CLI 오류

## 규칙

| ID | 심각도 | 이름 | 근거 | 설명 |
| --- | --- | --- | --- | --- |
| AL001 | HIGH | `skill-frontmatter` | Agent Skills | `SKILL.md`에 YAML frontmatter가 없거나 필수 필드(`name`, `description`)가 누락됨 |
| AL002 | MEDIUM | `broken-reference` | - | 아티팩트 내 상대 파일/경로 참조가 실제로 존재하지 않음 |
| AL003 | MEDIUM | `single-token-budget` | - | 단일 아티팩트 추정 토큰(`bytes // 4`)이 개별 예산을 초과함 |
| AL004 | LOW | `total-token-budget` | - | 전체 아티팩트 추정 토큰 합계(`bytes // 4`)가 저장소 예산을 초과함 |
| AL005 | MEDIUM | `duplicate-paragraphs` | - | 긴 문단이 여러 에이전트 지침 파일에 중복되어 동기화 드리프트 위험이 있음 |
| AL006 | LOW | `missing-agents-md` | AGENTS.md | `CLAUDE.md`, `GEMINI.md`, `.cursorrules`가 있으나 `AGENTS.md`가 없음 |
| AL007 | HIGH | `unpinned-npx` | - | MCP 설정에서 `npx` 패키지를 고정 시맨틱 버전 없이 실행함 |
| AL008 | CRITICAL | `deprecated-mcp-package` | CVE-2026-150238 | 알려진 취약·지원 중단 MCP npm 패키지를 참조함 |
| AL009 | HIGH | `insecure-mcp-endpoint` | CVE-2026-150238 | MCP HTTP/SSE가 비루프백 주소에 바인딩되거나 비인증 평문 `http://` 원격 엔드포인트를 사용함 |
| AL010 | CRITICAL | `hardcoded-secret` | - | 아티팩트나 MCP 설정에서 하드코딩된 비밀키·토큰·자격 증명 패턴이 발견됨 |
| AL011 | HIGH | `hidden-unicode` | CVE-2021-42574 | 숨겨진 유니코드, 제로 너비 문자 또는 양방향 제어 문자가 포함됨 |
| AL012 | MEDIUM | `skill-placeholder` | - | `SKILL.md` 본문에 미해결 `TODO`/`FIXME` 또는 빈 마크다운 섹션이 남아 있음 |
| AL013 | LOW | `conflicting-rules` | - | 에이전트 지침 파일 간에 서로 상충하는 긍정/부정 지시 패턴이 존재함 |
| AL014 | MEDIUM | `symlink-escape` | - | 스캔 대상 디렉터리 내부의 심볼릭 링크가 저장소 루트 밖을 가리킴 |

## 출력 형식

- `text`: 사람이 읽기 쉬운 줄 단위 리포트와 마지막 `verdict:` 요약 줄
- `json`: `tool`, `version`, `mode`, `target`, `fail_on`, `max_tokens`, `total_budget`, `verdict`, `clean`, `summary`(`total`, `critical`, `high`, `medium`, `low`), `artifacts`, `findings`를 포함한 구조화 JSON
- `sarif`: SARIF `2.1.0` (`$schema`, `runs[0].tool.driver` + 14개 규칙 정의, `results`의 `ruleId`/`level`/`message.text`/`locations`)
- `markdown`: GitHub 등 마크다운 환경용 요약 헤더 및 표(`| Rule | Severity | Location | Message |`)

## 보안·프라이버시

- `AL010` 등으로 탐지된 비밀값은 모든 출력 형식(`text`/`json`/`sarif`/`markdown`)에서 `[REDACTED:<TYPE>]` 형태로 마스킹되며 원문 시크릿은 절대 출력하지 않습니다.
- `AL011`의 제로 너비·양방향 제어 문자도 `<U+XXXX>` 표기로 치환해 안전하게 표시합니다.
- `scan`·`map`·`rules` 및 `init --dry-run`은 대상 파일을 읽기만 합니다. `init --write`도 기존 파일을 덮어쓰지 않으며 `--out` 지정 시에도 대상이 이미 존재하면 종료 코드 `2`로 중단합니다.
- 네트워크 소켓·HTTP 클라이언트를 사용하지 않으며, `subprocess` 호출은 `map` 명령이 로컬 `git log`에서 `Co-Authored-By:` 통계를 읽을 때만 제한적으로 사용합니다.

## 한계

- 토큰 수는 모델별 토크나이저가 아닌 `bytes // 4` 근사치입니다.
- 비밀값 탐지(`AL010`), 깨진 경로 참조(`AL002`), 상충 규칙(`AL013`)은 정규식·휴리스틱 기반이므로 오탐 또는 미탐이 있을 수 있습니다.
- `map`의 git 통계는 로컬에 `git`이 있고 대상이 유효한 git 저장소일 때만 수집되며, 그렇지 않은 경우 오류 없이 우아하게 건너뜁니다.

## English summary

`agentlint` (`v1.0.0`) is a zero-dependency, offline, deterministic static security and quality linter for AI coding agent artifacts (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`, `SKILL.md`, `.mcp.json`, `server.json`). Built as a single Python 3.10+ standard-library CLI (`agentlint.py`), it provides four subcommands—`scan`, `map`, `init`, and `rules`—with `text`, `json`, `sarif` (v2.1.0), and `markdown` outputs, 14 built-in rules (`AL001`–`AL014`), `bytes // 4` token budgeting, and automatic `[REDACTED:<TYPE>]` secret masking. `README.md` includes a step-by-step integration guide (GitHub Actions, pre-commit, rollback), and `PROMPT.md` is a copy-paste prompt that lets any AI coding agent install, verify, and wire the linter into a repository.
