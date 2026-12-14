# WebMap2

**WebMap2**는 Burp Suite와 함께 사용하는 로컬 웹 모의해킹 정찰(Recon) · JS 분석 워크벤치입니다.  
기존 `WebMap`의 코드를 복사·이식하지 않고, **실전 웹 모의해커의 작업 동선과 관점에서 처음부터 새로 설계(Clean-Room Redesign)**하며, 모든 기능을 **설계 → 구현 → 자기 비평 → 개선 → 검증의 반복 정제 루프**로 다듬어 구축합니다.  
Burp가 트래픽 변조와 재전송 공격을 담당하는 동안, WebMap2는 브라우저가 받은 JavaScript·HTML·소스맵·HTTP 원문을 로컬 프로젝트 DB에 모아 **숨은 API, 요청 파라미터 키, 원본 소스, 민감정보·패시브 보안 단서**를 발굴합니다.

## Burp Suite와의 역할 분담

| 구분 | Burp Suite | WebMap2 |
|---|---|---|
| 요청 변조·공격 | Proxy, Repeater, Intruder | **수행하지 않음** (100% 수동·패시브·로컬) |
| 공격 표면 발굴 | 실제 전송된 요청 중심 | **JS 미호출 API(`CALL`/`TEMPLATE`), 파라미터 키, HTML `<form>`, 소스맵 원본** |
| 패시브 감사 | 기본 스캐너 | **Presidio(PII) + Betterleaks(Secret) + DOM XSS/JWT/쿠키/CORS 감사** |
| 점검 관리 | 사이트별 메모 | **자동 우선순위 태깅, DB 기반 숨김·검토 메모, Markdown/CSV 증적 리포트** |

## 주요 목표 기능

- **사용자 중심 UI/UX**: 탐색 흐름(필터링 → 원문·근거 점프 → 메모)이 끊기지 않는 2패널/상세 뷰, 메서드·상태·소스 배지, 빠른 필터 칩, 직관적 상태·빈 화면 안내, 키보드 단축키 및 패널 너비 조절 지원
- **레거시 + 최신 웹 범용 지원**:
  - **최신 웹(SPA)**: Vite/Next.js/React/Vue 번들의 범용 `Sink → Caller` 추적, 서브도메인 API 자동 분배, `.map` 원본 소스 트리, GraphQL·WebSocket 지원
  - **레거시 웹(SSR/jQuery)**: HTML `<form>`·`<input>`·인라인 `<script>` 분석, `$.ajax`/`$.post`/`$.get`/`XMLHttpRequest`, `.do`/`.jsp`/`.aspx` 및 상대경로(`urljoin`)·`x-www-form-urlencoded` 폼 파라미터 지원
- **Chrome MV3 캡처 확장**: CDP 기반 실제 전송 헤더(`wire_request_headers`) 확보, 서브도메인 스코프(2단계 ccTLD 지원), 업로드 동시성 큐잉 및 안정적 대용량 캡처
- **고속 뷰어 & 패시브 감사**: 대형 JS 200 KB 윈도우 슬라이싱(전체 복사 유지), 다중 포맷터, PrismJS 구문 강조, `JS 호출식만 보기` 및 우선순위 필터, PII/Secret/JWT/CORS/DOM SAST 감사

## 예정 디렉터리 구조

```text
webmap2/
├── AGENTS.md                    # 개발 지침 및 검증 원칙
├── README.md                    # 프로젝트 개요 및 실행 안내
├── start.py                     # 로컬 런처 진입점 (예정)
├── requirements.txt             # Python 의존성 (예정)
├── docs/
│   ├── ROADMAP.md               # Phase 0 ~ Phase 4 마스터 로드맵 및 /goal 프롬프트
│   └── architecture.md          # 모듈 분리, SQLite(WAL) 스키마, 보안 모델 설계
├── backend/
│   ├── app/
│   │   ├── routers/             # capture, sites, scripts, audit, projects 라우터
│   │   ├── services/            # 세션 관리, 분석 오케스트레이션, 리포트 생성
│   │   ├── store/               # SQLite(WAL) 저장소 및 마이그레이션
│   │   └── analyzers/           # JS AST(Babel), HTML, 소스맵, Presidio, Betterleaks, 패시브 감사
│   ├── web/                     # 빌드 없는 ES Module 기반 프론트엔드 SPA
│   └── tests/                   # pytest + node --test 테스트 스위트
└── chrome-capture-extension/    # Chrome Manifest V3 캡처 확장
```

## 문서 및 시작 안내

- 구현 로드맵 및 `/goal` 시작 프롬프트: [docs/ROADMAP.md](docs/ROADMAP.md)
- 목표 아키텍처 및 스키마 설계: [docs/architecture.md](docs/architecture.md)
- 개발 규칙 및 검증 기준: [AGENTS.md](AGENTS.md)

### 향후 실행·테스트 명령 (Phase 0 구축 후)

```sh
npm --prefix backend ci
python start.py
python -m pytest backend
node --test backend/tests/*.cjs
```
