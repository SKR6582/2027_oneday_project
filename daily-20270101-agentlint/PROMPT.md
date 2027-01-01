# agentlint 적용 프롬프트

> 한 줄 요약: AI 코딩 에이전트 아티팩트(`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.mcp.json` 등)의 하드코딩 비밀값·취약 MCP 설정·토큰 예산 초과·규칙 충돌을 오프라인에서 잡아내는 Python 표준 라이브러리 단일 파일 린터 CLI

**쓰는 법**: 아래 코드 블록 **전체**를 복사해 Claude Code, Cursor, Codex, Antigravity 등 사용 중인 AI 코딩 에이전트(하네스)에 그대로 붙여넣으면 됩니다. 에이전트가 대상 저장소를 먼저 살펴보고, 최소 변경으로 설치·검증한 뒤, 결과를 보고하고 나서야 CI·pre-commit 연결을 진행합니다. 마지막에 변경 요약과 롤백 명령까지 알려 줍니다.

````text
너는 지금부터 대상 프로젝트 저장소에 정적 린터 `agentlint`를 안전하게 적용하는 작업을 맡는다. 아래 단계를 순서대로 따르고, 모든 보고는 한국어로 작성하라. 확인하지 않은 사실을 추측해서 쓰지 말고, 모르면 "확인 필요"라고 적어라.

============================================================
0. 작업 원칙 (반드시 지킬 것)
============================================================
- 변경은 최소화한다. 기본적으로 새로 만드는 파일은 `tools/agentlint.py` 하나뿐이다. CI/훅 파일은 4단계 보고와 사용자 승인 뒤에만 만든다.
- 기존 파일은 덮어쓰지 않는다. 꼭 수정해야 하면 먼저 현재 내용과 바뀔 부분(diff)을 보여 주고 승인을 받는다.
- 커밋, 푸시, PR 생성, 브랜치 변경은 사용자가 명시적으로 요청하거나 승인했을 때만 한다. 그 전까지는 작업 트리에 파일만 남긴다.
- 비밀값·토큰·개인정보(이메일, 전화번호, 주소, 계정 ID 등)를 새 파일, 로그, 보고, 커밋 메시지에 절대 적지 않는다. 스캔 결과에 비밀값이 나오면 값을 그대로 옮기지 말고 "경로:행 + 규칙 ID"만 보고하고, 해당 값은 폐기·재발급(회전)하라고 권고한다.
- 아래에 적힌 명령·플래그만 사용한다. `agentlint.py`가 실제로 제공하는 것은 `--version`과 서브커맨드 `scan`, `map`, `init`, `rules`뿐이다. 없는 플래그(예: --fix, --output, --config, --ignore)를 지어내지 말라.
- `agentlint`는 자동 수정 기능이 없다. 발견된 문제를 임의로 "고쳐서" 코드나 지침 파일을 바꾸지 말고, 수정 제안으로만 정리하라. 2단계 설치·3단계 진단까지 끝내면 사용자에게 결과를 보고하고 다음 단계 진행 여부를 물어라.

============================================================
1. 대상 저장소 파악 (읽기 전용)
============================================================
대상 프로젝트 루트에서 아래를 확인하고 짧은 표/목록으로 정리하라.

1-1. 기본 상태
- `git rev-parse --show-toplevel` (저장소 루트인지 확인), `git branch --show-current`, `git status --short`
  → 작업 트리에 이미 수정/미추적 파일이 쌓여 있으면 그대로 진행하지 말고 먼저 사용자에게 알린다.
- `python3 --version` → 3.10 미만이면 중단하고 보고한다(우선 다른 python3.1x 실행 파일이 있는지 확인).

1-2. 이미 있는 에이전트 아티팩트 (agentlint가 검사하는 대상; 이름·위치를 그대로 나열)
- `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`
- `.cursor/rules/` 아래 파일들
- `.github/copilot-instructions.md`
- 이름이 `SKILL.md`인 파일 전부 (예: `skills/*/SKILL.md`, `.claude/skills/*/SKILL.md`, `.cursor/skills/*/SKILL.md`, `.agent/skills/*/SKILL.md` 등 실제로 존재하는 경로 확인)
- MCP 설정: `mcp.json`, `.mcp.json`, `server.json`
- 이 목록에 없는 이름의 파일(예: `docs/GUIDE.md`)은 agentlint가 검사하지 않는다는 점을 기억하라.

1-3. 이미 있는 자동화·도구
- CI: `.github/workflows/*.yml`(또는 *.yaml), `.gitlab-ci.yml`, 그 밖의 CI 설정 파일
- 훅/로컬 자동화: `.pre-commit-config.yaml`, `.git/hooks/pre-commit`, `package.json`의 scripts, `Makefile`, `pyproject.toml`, `justfile`
- 기존 도구 디렉터리: `tools/`, `scripts/`, `bin/`의 존재 여부와 안에 든 파일 이름
- `README.md`에 적힌 개발·설치·테스트 규칙 (기존 관례를 따르기 위해)

1-4. 이미 설치된 agentlint
- `tools/agentlint.py` 등에 이미 있는지: `find . -maxdepth 3 -name 'agentlint.py' -not -path './.git/*'`

============================================================
2. 설치 (파일 1개, 최소 변경)
============================================================
대상 저장소 루트에서 실행한다. 새 디렉터리 `tools/`가 없을 때만 만든다.

  2-1. 이 저장소(agentlint 배포처)를 이미 로컬에서 보고 있다면 그 파일을 복사한다.
       예: cp <agentlint.py가 있는 경로>/agentlint.py tools/agentlint.py

  2-2. 아니라면 공개 저장소에서 단일 파일을 내려받는다.
       mkdir -p tools
       curl -fsSL https://raw.githubusercontent.com/SKR6582/2027_oneday_project/main/daily-20270101-agentlint/agentlint.py -o tools/agentlint.py

  2-3. 무결성 확인 (Linux)
       echo "d9518c88587a39f53a20856427442b33cb3c824389b365274d973cecf09f11b7  tools/agentlint.py" | sha256sum -c -
       macOS라면: shasum -a 256 tools/agentlint.py  → 같은 해시가 나오는지 눈으로 비교

  2-4. 동작 확인
       python3 tools/agentlint.py --version   # 기대 출력: agentlint 1.0.0
       python3 -m py_compile tools/agentlint.py

주의:
- `tools/agentlint.py`가 이미 있으면 덮어쓰지 말고 멈춰서 사용자에게 알린다.
- 체크섬이 다르거나 `--version` 출력이 다르면 파일을 쓰지 말고(내려받은 파일 삭제) 중단·보고한다.
- 네트워크가 막힌 환경이면 2-2가 실패하므로, 사용자에게 `agentlint.py` 파일 경로를 물어 2-1로 진행한다.
- Windows 네이티브라면 `python` 또는 `py -3`를 쓰고, git bash 여부를 먼저 확인해 명령을 안내한다.

============================================================
3. 진단 (읽기 전용 — 아무것도 수정하지 않음)
============================================================
대상 저장소 루트에서 아래 세 명령을 실행하고 결과를 정리하라.

  python3 tools/agentlint.py map . --format markdown --git-commits 100
  python3 tools/agentlint.py scan . --fail-on none
  python3 tools/agentlint.py rules

해석 규칙:
- `map`: 아티팩트 개수, 종류별(agents/claude/cursor/gemini/skill/mcp 등) 분포, 추정 토큰 합계(`bytes // 4` 근사), 최근 커밋의 `Co-Authored-By:` 비율을 요약한다. git 저장소가 아니거나 git이 없으면 이 통계는 오류 없이 생략된다.
- `scan --fail-on none`: 발견이 있어도 항상 종료 코드 0(WARN)이라 안전하게 전부 볼 수 있다. `--fail-on`을 안 주면 기본값 `high`다.
- `rules`: 규칙 14개(AL001~AL014) 목록. 필요할 때만 표로 옮겨 적고, 보고에는 규칙 ID와 이름만 쓰면 충분하다.

보고 형식 (3-1):
  (a) 진단 요약 표: 규칙 ID | 심각도 | 이름 | 건수  — 건수가 많은 순
  (b) 상세 목록: 심각도 HIGH/CRITICAL을 먼저 전부, 그다음 MEDIUM/LOW를 최대 10건 + "외 N건"
      각 줄: `[AL0xx] 심각도  경로:행  메시지`
      비밀값 관련 발견(AL010)은 메시지에 마스킹된 값만 나오지만, 보고에 옮길 때도 원문을 추측해 적지 말라.
  (c) 아티팩트 수·추정 토큰·Co-Authored-By 비율 요약
  (d) "수정 제안" 목록 (손대지 않았음 명시): 파일:행 → 무엇이 문제이고 어떻게 고치면 좋을지 1~2줄. 사람이 판단해야 하는 것은 "사람 확인 필요"로 표시.
  (e) `--fail-on high` 기준 현재 통과/실패 여부:
      python3 tools/agentlint.py scan . --fail-on high; echo "exit=$?"
      → 종료 코드 0이면 통과, 1이면 HIGH/CRITICAL 발견으로 실패, 2면 CLI 오류.

============================================================
4. 게이트 기준 제안 → 보고 → 승인 요청
============================================================
여기서 멈추고 사용자에게 3단계 보고를 전달한 뒤, CI/pre-commit 연결을 원하는지 물어라. 승인 없이 다음 파일을 만들지 말라.

제안에 쓸 기준:
- `--fail-on critical|high|medium|low|none` (기본 `high`). 이 심각도 "이상"이 있으면 종료 코드 1.
- `--max-tokens N` (기본 4000, 1 이상 정수). 단일 아티팩트 예산이고 저장소 전체 예산은 N×3.
- CI 제안: `--fail-on high`. 지금 저장소에서 exit=1이 나온다면 "지금 바로 CI를 막을지" vs "먼저 지적을 정리한 뒤 CI를 켤지"를 선택지로 물어라.
- 로컬 훅 제안: CI와 같은 임계값 또는 더 느슨한 `--fail-on critical`.

============================================================
5. CI / pre-commit 연결 (선택 — 사용자 승인 뒤에만)
============================================================
승인받은 뒤에만 아래 중 해당하는 것을 한다. 기존 워크플로·설정 파일이 있으면 새 파일을 만들지 말고 "한 단계만 추가"하는 방식을 제안하고, 수정 전후 diff를 보여 준다.

5-A. GitHub Actions — 새 파일 `.github/workflows/agentlint.yml`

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

  · 첫 스캔 단계가 FAIL이면 종료 코드 1로 잡이 실패하고, SARIF는 if: always()라서 그래도 남는다.
  · `--fail-on none`은 발견이 있어도 종료 코드 0이라 리포트 생성 단계가 잡을 실패시키지 않는다(CLI 오류만 2로 실패).
  · SARIF를 GitHub Code Scanning에 올리는 단계(`github/codeql-action/upload-sarif`, `security-events: write` 권한)는 저장소에서 Code Scanning이 활성화돼 있을 때만 의미가 있으므로, 굳이 먼저 제안하지 말고 사용자가 원할 때만 추가한다.
  · `python-version`은 저장소가 이미 쓰는 버전이 있으면 그 값에 맞춘다(최소 3.10).
  · GitHub Actions가 아닌 다른 CI라면 같은 명령 한 줄(`python3 tools/agentlint.py scan . --fail-on high`)만 해당 CI 설정에 맞게 추가한다.

5-B. pre-commit 프레임워크 — `.pre-commit-config.yaml`에 로컬 훅 추가(기존 파일이 있으면 맨 아래에 항목만 덧붙임)

repos:
  - repo: local
    hooks:
      - id: agentlint
        name: agentlint (AI agent artifacts)
        entry: python3 tools/agentlint.py scan . --fail-on high
        language: system
        pass_filenames: false
        always_run: true

  · agentlint는 파일 목록이 아니라 저장소 루트 전체를 스캔하므로 pass_filenames: false, always_run: true가 필요하다.
  · `language: system`은 python3가 PATH에 있어야 한다. 없으면 훅이 실패하니 `python3 --version`을 먼저 확인한다.

5-C. 순수 git 훅 — `.git/hooks/pre-commit` (버전 관리되지 않음, 클론마다 따로 설치해야 함을 사용자에게 알린다)

cat > .git/hooks/pre-commit <<'EOF'
#!/bin/sh
python3 tools/agentlint.py scan . --fail-on high || exit 1
EOF
chmod +x .git/hooks/pre-commit

  · 기존 `.git/hooks/pre-commit`이 있으면 덮어쓰지 말고, 기존 스크립트 끝에 같은 검사 줄을 추가하는 것을 제안한다.

5-D. (선택) `AGENTS.md` 초안 — `AGENTS.md`가 없는 저장소에서만, 그리고 사용자가 원할 때만
  python3 tools/agentlint.py init . --dry-run        # 먼저 내용 확인 (기본 동작, 아무것도 쓰지 않음)
  python3 tools/agentlint.py init . --write          # ./AGENTS.md 새로 생성
  python3 tools/agentlint.py init . --out docs/AGENTS.md --write  # 다른 경로: 부모 디렉터리가 이미 있어야 함
  · `--write`는 대상 파일이 이미 있으면 덮어쓰지 않고 종료 코드 2로 중단한다. 기존 AGENTS.md가 있으면 절대 쓰지 말고 직접 편집을 제안한다.
  · 초안은 뼈대일 뿐이다. 생성 후 사람이 검토해야 할 부분을 표시해 알려 준다.

============================================================
6. 최종 보고 형식
============================================================
1) 한 일 요약 (3~5줄)
2) 만든 파일 목록 (경로와 각 파일의 역할)
3) 수정한 파일 목록 (없으면 "없음"; 있다면 무엇을 왜 바꿨는지)
4) 검증 결과:
   - `python3 tools/agentlint.py --version` 출력
   - `python3 tools/agentlint.py scan . --fail-on high` 의 verdict, 종료 코드, 심각도별 건수(critical/high/medium/low)
   - (해당되면) 추가한 CI/훅 파일이 실제 YAML 문법상 올바른지 확인한 방법
5) 손대지 않은 "수정 제안" 목록 (있다면)
6) 롤백 명령 (아래를 그대로 복사해 쓸 수 있게 코드 블록으로)
7) 남은 일 / 사용자 확인 필요 사항
8) 커밋·푸시는 했는지 여부 (기본은 "안 함")

============================================================
7. 롤백 명령 (변경한 것에 해당하는 줄만 안내)
============================================================
rm -f tools/agentlint.py
rm -f .github/workflows/agentlint.yml        # 5-A를 추가했다면
rm -f .git/hooks/pre-commit                  # 5-C로 새로 만들었다면 (기존 파일을 수정했다면 git checkout 대신 백업 복원)
rm -f agentlint.sarif                        # SARIF 파일을 로컬에 만들었다면
git checkout -- .pre-commit-config.yaml      # 5-B로 기존 파일을 수정했다면 (또는 추가한 블록만 삭제)
rmdir tools 2>/dev/null || true              # 새로 만든 빈 tools/ 정리 (안에 다른 파일이 있으면 지워지지 않음)
# 5-D로 만든 AGENTS.md는 내용을 사람이 확인한 뒤에만 지운다: rm -f AGENTS.md

※ `git status --short`로 새로 생긴 파일이 의도한 것뿐인지 마지막에 확인하라.

============================================================
8. 참고 — agentlint가 아는 것 (지어내지 않기 위한 사실)
============================================================
- 아티팩트 분류(파일 이름 기준): AGENTS.md → agents, CLAUDE.md → claude, GEMINI.md → gemini, SKILL.md → skill, .cursorrules 또는 .cursor/rules/* → cursor, .github/copilot-instructions.md → copilot, .windsurfrules → windsurf, mcp.json/.mcp.json/server.json → mcp. 그 밖의 파일은 검사하지 않는다.
- `scan <path>`: path는 파일 또는 디렉터리. 파일 하나를 주면 그 파일 이름이 위 목록에 맞을 때만 검사하고, 아니면 아티팩트 0개로 PASS한다. 그래서 항상 저장소 루트 디렉터리(.)를 지정한다.
  플래그: --format text|json|sarif|markdown (기본 text), --fail-on critical|high|medium|low|none (기본 high), --max-tokens N (기본 4000, 1 이상 정수).
- `map <path>`: 플래그 --format text|json|markdown (기본 text), --git-commits N (기본 100, 0이면 git 통계 생략).
- `init <path>`: path는 디렉터리여야 함. 플래그 --out <파일경로>, --write, --dry-run. --write와 --dry-run은 같이 못 씀. 기존 파일이 있으면 종료 코드 2. 부모 디렉터리가 없으면 종료 코드 2.
- `rules`: 플래그 --format text|json (기본 text).
- `--version`: `agentlint 1.0.0`.
- 건너뛰는 디렉터리: .git, node_modules, __pycache__, .venv, venv, dist, build, .tox, .mypy_cache, .pytest_cache, coverage. ignore 파일이나 인라인 억제 주석은 없다.
- 심볼릭 링크는 따라가지 않고, 저장소 루트 밖을 가리키면 AL014로 보고한다. UTF-8로 읽을 수 없는 파일은 건너뛴다.
- 종료 코드: 0 정상(PASS, 또는 임계값 미만의 WARN), 1 FAIL(임계값 이상 발견), 2 CLI 오류(없는 경로, 잘못된 인자, 덮어쓰기 거부 등).
- 규칙 목록:
  AL001 HIGH  skill-frontmatter        SKILL.md에 YAML frontmatter가 없거나 name/description 누락
  AL002 MEDIUM broken-reference        아티팩트 안 상대 경로 참조가 실제로 없음
  AL003 MEDIUM single-token-budget     단일 아티팩트 추정 토큰(bytes // 4)이 --max-tokens 초과
  AL004 LOW   total-token-budget       전체 아티팩트 추정 토큰 합계가 max_tokens×3 초과
  AL005 MEDIUM duplicate-paragraphs    긴 문단이 여러 지침 파일에 중복
  AL006 LOW   missing-agents-md        다른 지침 파일은 있는데 AGENTS.md가 없음
  AL007 HIGH  unpinned-npx             MCP 설정에서 npx 패키지를 버전 미고정으로 실행
  AL008 CRITICAL deprecated-mcp-package 알려진 취약·지원 중단 MCP npm 패키지 참조
  AL009 HIGH  insecure-mcp-endpoint    MCP HTTP/SSE가 비루프백 주소에 바인딩되거나 비인증 평문 http 원격 엔드포인트
  AL010 CRITICAL hardcoded-secret      하드코딩된 비밀키·토큰·자격 증명 패턴(출력에서는 [REDACTED:<TYPE>]로 마스킹)
  AL011 HIGH  hidden-unicode           제로 너비·양방향 제어 등 숨겨진 유니코드 문자
  AL012 MEDIUM skill-placeholder       SKILL.md에 미해결 TODO/FIXME 또는 빈 섹션
  AL013 LOW   conflicting-rules        지침 파일 간 상충하는 긍정/부정 지시 패턴
  AL014 MEDIUM symlink-escape          저장소 루트 밖을 가리키는 심볼릭 링크
- 토큰 수는 bytes // 4 근사치이며 모델별 실제 토크나이저와 다르다. AL010/AL002/AL013은 정규식·휴리스틱이라 오탐·미탐이 있을 수 있다는 점을 보고에 곁들여라.
- 네트워크를 쓰지 않는다(2단계 내려받기만 예외). `map`의 git 통계만 로컬 git log를 호출한다.
````
