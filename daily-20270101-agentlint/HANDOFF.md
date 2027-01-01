# HANDOFF

> 한 줄 요약: AI 코딩 에이전트 아티팩트(`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.mcp.json` 등)의 하드코딩 비밀값·취약 MCP 설정·토큰 예산 초과·규칙 충돌을 오프라인에서 잡아내는 Python 표준 라이브러리 단일 파일 린터 CLI

## 생성·구성 파일 목록

| 파일 | 역할 |
| --- | --- |
| `agentlint.py` | Python 3.10+ 표준 라이브러리 단일 파일 CLI (`v1.0.0`, `scan`/`map`/`init`/`rules`) |
| `test_agentlint.py` | `unittest` 기반 자동화 테스트 스위트 (35개 테스트) |
| `README.md` | 한 줄 요약, 한국어 사용 설명서, 배경 트렌드, **적용 방법**(설치→진단→CI/pre-commit→롤백→주의사항), 14개 규칙 표, 출력 스키마, 보안/한계 및 영어 요약 |
| `PROMPT.md` | 어떤 AI 코딩 하네스(Claude Code·Cursor·Codex·Antigravity 등)에 그대로 붙여넣어 설치·검증·CI 연동·롤백까지 하게 하는 자기완결 적용 프롬프트 |
| `HANDOFF.md` | 작업 인수인계 문서 |
| `LICENSE` | MIT 라이선스 (`Copyright (c) 2026 SKR6582`) |
| `fixtures/clean` | 정상 통과 기준 픽스처 (아티팩트 6개, finding 0건) |
| `fixtures/risky` | 위험 탐지 기준 픽스처 (아티팩트 7개 + 루트 밖 심볼릭 링크, AL001~AL014 전 규칙 탐지) |

## 문서 보강 내용 (2027-01-01)

- **한 줄 요약**: `README.md`·`PROMPT.md` 제목 바로 아래 `> 한 줄 요약: ...` 추가, `INDEX.md`의 2027-01-01 행과 같은 문장으로 맞춤.
- **적용 방법(`README.md`)**: 0단계 준비물 → 1단계 파일 하나 복사(`tools/agentlint.py`) → 2단계 읽기 전용 진단(`map`·`scan --fail-on none`·`rules`) → 3단계 기준(`--fail-on`·`--max-tokens`) → 4단계 `init` 초안 → 5단계 GitHub Actions 예시 → 6단계 pre-commit/git 훅 예시 → 7단계 AI 에이전트에 맡기기 → 롤백 명령 → 주의사항·제한.
- **`PROMPT.md`**: 대상 저장소 파악(아티팩트·CI·훅·기존 agentlint·git 상태) → 체크섬 확인 포함 최소 설치 → 진단·보고 → 승인 후에만 CI/훅 연결 → 최종 보고 형식 → 롤백 명령 → 실제 규칙/플래그 사실 정리. 프롬프트에는 `agentlint.py`에 실제로 있는 명령·플래그만 적었고(`scan`/`map`/`init`/`rules`/`--version`), 없어진 플래그를 지어내지 말라고 명시.
- 모든 예시 명령·플래그는 `agentlint.py`를 직접 실행해 동작을 확인한 것만 사용(`--format`, `--fail-on`, `--max-tokens`, `--git-commits`, `--out`, `--write`, `--dry-run`).
- `PROMPT.md`의 무결성 확인용 SHA-256은 `agentlint.py`의 현재 값(`d9518c88…f11b7`). `agentlint.py`를 고치면 이 값도 같이 고칠 것.

## 규칙 요약 (AL001~AL014)

- `AL001` (`HIGH`, `skill-frontmatter`): `SKILL.md` frontmatter 누락 또는 `name`/`description` 필드 누락
- `AL002` (`MEDIUM`, `broken-reference`): 존재하지 않는 상대 파일·경로 참조
- `AL003` (`MEDIUM`, `single-token-budget`): 단일 아티팩트 추정 토큰(`bytes // 4`) 예산 초과
- `AL004` (`LOW`, `total-token-budget`): 저장소 전체 아티팩트 추정 토큰 합계 예산 초과
- `AL005` (`MEDIUM`, `duplicate-paragraphs`): 에이전트 지침 파일 간 긴 문단 중복
- `AL006` (`LOW`, `missing-agents-md`): 타 에이전트 지침 파일 존재 시 `AGENTS.md` 누락
- `AL007` (`HIGH`, `unpinned-npx`): MCP 설정 내 버전 미고정 `npx` 패키지 실행
- `AL008` (`CRITICAL`, `deprecated-mcp-package`): 알려진 취약·지원 중단 MCP npm 패키지 참조
- `AL009` (`HIGH`, `insecure-mcp-endpoint`): 비루프백 바인딩 또는 비인증 평문 `http://` MCP 엔드포인트
- `AL010` (`CRITICAL`, `hardcoded-secret`): 하드코딩된 비밀키·토큰·자격 증명 패턴 탐지 및 마스킹
- `AL011` (`HIGH`, `hidden-unicode`): 제로 너비·양방향 제어 유니코드 문자 탐지
- `AL012` (`MEDIUM`, `skill-placeholder`): `SKILL.md` 내 미해결 `TODO`/`FIXME` 또는 빈 섹션
- `AL013` (`LOW`, `conflicting-rules`): 지침 파일 간 상충하는 긍정/부정 규칙 패턴
- `AL014` (`MEDIUM`, `symlink-escape`): 저장소 루트 밖을 가리키는 심볼릭 링크

## 검증 결과

- 문법 컴파일(`python3 -m py_compile agentlint.py test_agentlint.py`): 오류 없음 (exit 0)
- 단위 테스트(`python3 -m unittest test_agentlint.py -v`): 35개 실행, 35개 전부 통과 (`OK`)
- 클린 픽스처 스캔(`./agentlint.py scan fixtures/clean`): `PASS` (findings 0건, exit 0)
- 리스키 픽스처 스캔(`./agentlint.py scan fixtures/risky --fail-on low`): `FAIL` (findings 30건, AL001~AL014 모두 1건 이상, exit 1)
- 위생 검사(`grep` 민감 문자열·원시 토큰 리터럴 검사): `README.md`, `HANDOFF.md`, `test_agentlint.py` 모두 0건

### 문서 보강 후 재검증 (2027-01-01, `main`)

- `python3 -m unittest test_agentlint.py`: 35개 실행, 35개 모두 통과 (`OK`), `__pycache__`는 커밋 전 삭제
- README·PROMPT에 적은 예시 명령을 임시 git 저장소에서 그대로 실행해 확인: 체크섬 검사(`OK`), `--version` → `agentlint 1.0.0`, `map --format markdown`, `scan --fail-on none`(exit 0), `rules --format json`, `scan --fail-on high`(exit 0/1), `init --dry-run`/`--write`(기존 파일 있으면 exit 2), `--format sarif` 리다이렉트(유효한 SARIF 2.1.0 JSON, 규칙 14개), `.git/hooks/pre-commit` 훅(exit 0), 롤백 명령
- README·PROMPT의 YAML 블록 두 개(GitHub Actions 워크플로, `.pre-commit-config.yaml`)를 `yaml.safe_load`로 파싱해 문법 확인
- 공개 저장소 위생 검사: `README.md`, `PROMPT.md`, `HANDOFF.md`, `INDEX.md`에서 내부 환경명·비밀값·개인정보·웹훅/터널 주소·원시 토큰 0건 (픽스처의 `FAKE` 접두 더미 토큰과 이를 인용한 테스트 코드만 기존부터 존재)

## 남은 일·개선 아이디어

- 이 저장소 자체에는 아직 CI 워크플로를 걸지 않음 (`README.md` 5단계 예시를 그대로 `.github/workflows/agentlint.yml`로 추가하면 됨)
- `AL008` 취약 MCP 패키지 목록을 별도 오프라인 버전 정책 파일로 확장할 수 있는 옵션 검토
- 다국어 지침 파일에 대한 `AL013` 상충 규칙 패턴 보강
- 경로별 제외(ignore) 설정 파일 지원 검토 (현재는 고정 `SKIP_DIRS`만 존재)
