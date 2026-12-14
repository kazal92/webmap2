# WebMap2 개발 지침

WebMap2는 Burp Suite와 완전 분리 병행해 사용하는 로컬 웹 모의해킹 Recon 워크벤치다.  
Chrome으로 캡처한 HTTP·JS·소스맵을 로컬에 저장하고, Burp가 놓치는 **JS 숨은 API, 요청 파라미터 키, 소스맵 원본 소스, 민감정보(PII/Secret), 클라이언트·패시브 보안 감사 근거**를 탐색·정리한다.  
전체 로드맵은 [docs/ROADMAP.md](docs/ROADMAP.md), 목표 구조는 [docs/architecture.md](docs/architecture.md), 개요는 [README.md](README.md)를 참고한다.

## 핵심 정체성과 설계 철학

- **시니어 웹 모의해커 관점의 클린룸(Clean-Room) 신규 설계**: 기존 `E:\Works\WebMap` 코드를 그대로 복사하거나 기계적으로 이식하지 않는다. 기존 프로젝트는 도메인 참고 사례로만 삼고, 실전 웹 모의해커가 Burp Suite와 병행할 때 가장 빠르고 정확하게 취약점 단서를 발굴할 수 있는 구조와 UX를 백지에서 새로 설계·구현한다.
- **Burp Suite 담당**: HTTP 트래픽 프록시 변조, Repeater 재전송, Intruder 퍼징, 능동 스캐닝
- **WebMap2 담당**: JS 번들 속 미호출 API(`CALL` / `TEMPLATE`) 발굴, JS/HTML 파라미터 키 추출, 소스맵 원본 트리 열람, 오프라인 민감정보·JWT/쿠키/CORS 감사, 점검 태깅·메모·증적 리포트

## 반복 정제 루프 (Iterative Refinement Loop)

모든 기능과 Phase는 단발성 구현으로 끝내지 않고, 아래 5단계 루프를 **최소 2회 이상** 반복하며 완성도를 끌어올린다.

1. **설계 및 가설 수립**: 웹 모의해커의 실제 점검 시나리오(SPA, 레거시 SSR, 난독화/대용량 번들, 인증/세션 흐름)와 실패 가능 지점을 먼저 정의한다.
2. **구현**: 계층 책임(Extension / Backend Router·Service·Analyzer·Store / Frontend ES Module)을 지켜 최소 단위로 구현한다.
3. **모의해커 관점 자기 비평(Self-Critique)**: 구현 직후 아래 5가지 질문으로 스스로 결함을 찾는다.
   - *UX*: 모의해커가 클릭 수를 줄이고 즉시 근거 원문과 파라미터를 확인할 수 있는가?
   - *누락*: 상대경로, 동적 URL 조합, HTML `form`/`input`, 인라인 스크립트, 비표준 메서드/헤더를 놓치지 않는가?
   - *오탐*: 정적 에셋, 라이브러리 상수, 주석/CSS 문자열 때문에 노이즈가 과도하지 않은가?
   - *호환성*: 최신 SPA(Vite/Next/Webpack)와 레거시 SSR(JSP/PHP/Spring/ASP.NET) 양쪽에서 모두 동작하는가?
   - *성능*: 수 MB 대용량 번들이나 수천 건 캡처 시 UI 프리징이나 메모리 병목이 없는가?
4. **리팩터링 및 보완**: 발견한 약점, 에지 케이스, UX 마찰, 코드 중복을 즉시 수정한다.
5. **자동화 검증**: `pytest`와 `node --test`를 실행해 회귀를 검증하고, 기준 미달 시 1단계부터 다시 반복한다.

## 작업 절차

- 구현 범위가 불명확하면 먼저 확인한다.
- 코드 수정 전에 변경 파일, 구현 계획, 검증 방법을 설명한다. 사용 흐름이나 입력·예상 결과를 예로 들고 “이 계획대로 진행할까요?”라고 묻는다. 승인된 범위에서 필요한 변경을 진행한다.
- 완료 시 변경 파일, 실제 검증 결과, 오류나 남은 작업을 한국어로 보고한다. 코드 식별자는 영어로 쓴다.

## 구현 및 아키텍처 원칙

- **기술 스택**: Python 3.12 이상, FastAPI, SQLite(WAL), pytest, Node.js(Babel, PrismJS, Cytoscape, `node --test`), Chrome Manifest V3, 빌드 없는 네이티브 ES Module 프론트엔드
- **공격 요청 금지**: 실제 점검 대상에 공격 요청·능동 스캔 패킷을 자동 전송하지 않는다.
- **100% 로컬 동작 & OS 호환**: 외부 클라우드 전송 없이 오프라인 동작하며 Windows와 WSL2/Linux 모두에서 실행·테스트 가능해야 한다.
- **단일 파일 비대화 금지 (모듈화 필수)**:
  - 백엔드(`backend/app/`)는 `routers/`, `services/`, `store/`, `analyzers/` 계층으로 분리한다.
  - 프론트엔드(`backend/web/`)는 단일 거대 JS 파일을 만들지 않고 네이티브 ES Module(`web/js/*.js`)로 기능별 분리한다.
- **영속화 일관성**: 경로 숨김(`hidden`), 우선순위 태그, 검토 상태·메모, 분석 캐시는 브라우저 `localStorage`가 아니라 프로젝트 SQLite DB에 저장한다.
- **대형 파일 안전성**: 대용량 JS/본문 렌더링 시 UI 프리징을 막기 위해 윈도우 슬라이싱(200 KB)과 전체 원문 복사 분리를 기본 유지한다.
- **사용자 중심 UI/UX 원칙**:
  - 펜테스터의 작업 흐름(탐색 → 빠른 필터 → 근거·원문 확인 → 메모)이 끊기지 않는 직관적 레이아웃을 유지한다.
  - 메서드·상태 코드·소스(`HTTP` / `CALL` / `HTML 폼` / `STRING`) 배지와 빠른 필터 칩으로 정보 계층을 명확히 하고, 라이브러리 노이즈를 분리한다.
  - 진행률·빈 상태·오류·대형 파일 안내를 구체적이고 행동 가능한 문구로 표시하며, 키보드 탐색·패널 리사이즈·원클릭 복사 등 실사용 편의성을 보장한다.
- **레거시 + 최신 웹 범용 호환성**:
  - 특정 사이트나 단일 프레임워크에 종속된 하드코딩을 금지한다.
  - 최신 SPA(React/Vue/Next.js/Vite, Axios/Fetch, 서브도메인 API, GraphQL, WebSocket, 소스맵)와 레거시 SSR 웹(JSP/Spring/PHP/ASP.NET, `.do`/`.jsp`/`.aspx`, `$.ajax`/`$.post`/`$.get`, `XMLHttpRequest`, HTML `<form>`·인라인 `<script>`, `x-www-form-urlencoded`, 상대경로) 모두를 웹 표준과 범용 `Sink → Caller` 파이프라인으로 일관되게 처리한다.

## 검증 원칙

- 백엔드 주요 기능 변경은 `pytest` 단위·통합 테스트로 확인한다. 저장소 루트에서 `python -m pytest backend`를 실행한다.
- 프론트엔드 순수 함수(포맷터, 슬라이싱, 필터링 등)와 Chrome 확장 워커(`worker.js`)는 `node --test` 단위 테스트로 반드시 검증한다.
- 테스트에는 최신 웹(SPA/Vite/Next.js/서브도메인)과 레거시 웹(SSR/HTML form/인라인 script/jQuery/상대경로) fixture를 모두 포함한다.
- 테스트는 격리된 임시 프로젝트 저장소·설정(`WEBMAP_CONFIG`, `WEBMAP_CHROME_PROJECTS`)과 로컬 fixture를 사용하며, 외부 점검 대상에 네트워크 요청을 보내지 않는다.
- 기존 테스트가 실패하면 원인을 파악하고 수정한다. 실행한 테스트와 확인하지 못한 항목을 구분해 보고한다.
