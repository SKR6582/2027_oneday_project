# agentlint

AI 코딩 에이전트 아티팩트(`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`, `SKILL.md`, `.mcp.json`, `server.json` 등)를 오프라인에서 결정론적으로 점검하는 정적 보안·품질 린터입니다. Python 3.10+ 표준 라이브러리만으로 동작하는 단일 파일 CLI(`agentlint.py`)로, 네트워크 통신이나 외부 패키지 없이 동일한 입력에 대해 항상 같은 결과를 반환합니다.

## 왜 만들었나

최근 오픈소스 저장소에서 AI 에이전트 설정과 스킬 파일이 빠르게 확산되면서 보안·일관성·컨텍스트 비용 문제가 함께 커지고 있습니다.

1. **에이전트 아티팩트의 주류화** — *State of GitHub Trending 2026* (Developers Digest, 2026-12-29, [원문](https://www.developersdigest.tech/blog/state-of-github-trending-2026-natural-language-and-agent-skills))에 따르면 분석 대상 388개 저장소 중 68.6%(266개)가 에이전트 아티팩트를 포함하며(`AGENTS.md` 53.1%, `SKILL.md` 45.1%, `CLAUDE.md` 34.3%, MCP 매니페스트 13.9%), `SKILL.md` 채택률은 43.9%에서 58.0%로 상승했고 커밋의 13.8%에 AI `Co-Authored-By:` 트레일러가 포함되었습니다.
2. **MCP 서버 보안 취약점 지속** — UI-TARS MCP 서버 후속 분석(CVE-2026-150238·GHSA-h392-jwjc-v348, Corgea 2026-12-31 업데이트, [원문](https://corgea.com/research/ui-tars-agent-infra-mcp-server-unauthenticated-rce-cve-2026-81735-december-2026))에서 `mcp-http-server` 1.2.5 및 `@agent-infra/*` 1.2.30에서도 Host 검증 부재, 경로 접두사 우회, 심볼릭 링크 탈출 취약점이 미수정 상태로 확인되었습니다.
3. **멀티 에이전트 공존과 규칙 비대화** — 2026년 GitHub 스타 상위 10개 프로젝트가 모두 AI 에이전트 관련 저장소로 집계되는 가운데(The New Stack 2026-12-31 [원문](https://thenewstack.io/github-stars-ai-agents/), SteadyVane 2026-12-30 [원문](https://steadyvane.com/standings/2026-12-30/)), 여러 에이전트 지침 파일이 한 저장소에 공존하면서 중복 문단, 상충 규칙, 토큰 예산 초과가 빈번해졌습니다.

## 설치

Python 3.10 이상이 필요합니다. 별도 의존성 설치 없이 오프라인으로 바로 실행할 수 있습니다.

```bash
chmod +x agentlint.py
./agentlint.py --version
```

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

`agentlint` (`v1.0.0`) is a zero-dependency, offline, deterministic static security and quality linter for AI coding agent artifacts (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`, `SKILL.md`, `.mcp.json`, `server.json`). Built as a single Python 3.10+ standard-library CLI (`agentlint.py`), it provides four subcommands—`scan`, `map`, `init`, and `rules`—with `text`, `json`, `sarif` (v2.1.0), and `markdown` outputs, 14 built-in rules (`AL001`–`AL014`), `bytes // 4` token budgeting, and automatic `[REDACTED:<TYPE>]` secret masking.
