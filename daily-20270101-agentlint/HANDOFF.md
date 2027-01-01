# HANDOFF

## 생성·구성 파일 목록

| 파일 | 역할 |
| --- | --- |
| `agentlint.py` | Python 3.10+ 표준 라이브러리 단일 파일 CLI (`v1.0.0`, `scan`/`map`/`init`/`rules`) |
| `test_agentlint.py` | `unittest` 기반 자동화 테스트 스위트 (35개 테스트) |
| `README.md` | 한국어 사용 설명서, 배경 트렌드, 14개 규칙 표, 출력 스키마, 보안/한계 및 영어 요약 |
| `HANDOFF.md` | 작업 인수인계 문서 |
| `LICENSE` | MIT 라이선스 (`Copyright (c) 2026 SKR6582`) |
| `fixtures/clean` | 정상 통과 기준 픽스처 (아티팩트 6개, finding 0건) |
| `fixtures/risky` | 위험 탐지 기준 픽스처 (아티팩트 7개 + 루트 밖 심볼릭 링크, AL001~AL014 전 규칙 탐지) |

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

## 남은 일·개선 아이디어

- CI 파이프라인(예: GitHub Actions)에 `agentlint.py scan . --format sarif` 및 `test_agentlint.py` 실행 워크플로 추가
- `AL008` 취약 MCP 패키지 목록을 별도 오프라인 버전 정책 파일로 확장할 수 있는 옵션 검토
- 다국어 지침 파일에 대한 `AL013` 상충 규칙 패턴 보강
