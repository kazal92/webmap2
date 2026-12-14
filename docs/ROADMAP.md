# WebMap2 마스터 로드맵

Burp Suite와 병행하는 로컬 웹 모의해킹 Recon · JS 분석 도구 **WebMap2**의 단계별 구축 계획입니다.  
기존 `E:\Works\WebMap`의 코드를 복사·이식하지 않고, **시니어 웹 모의해커의 실전 작업 흐름과 관점에서 처음부터 새로 설계(Clean-Room Redesign)**하며, 매 Phase마다 **반복 정제 루프(설계 → 구현 → 자기 비평 → 개선 → 검증)**를 거쳐 완성도를 높입니다.

---

## 핵심 설계 원칙

1. **시니어 웹 모의해커 관점의 클린룸 설계**:
   - 기존 코드를 그대로 복제하지 않는다. "실제 웹 모의해킹에서 Burp Suite 옆에 두고 무엇을 가장 자주 보며 어디서 시간을 허비하는가"를 기준으로 데이터 모델, 분석 파이프라인, UI 동선을 백지에서 설계한다.
2. **사용자 중심 UI/UX**:
   - 펜테스터의 작업 흐름(탐색 → 빠른 필터 → 근거·원문 점프 → 검토 메모)이 한 화면에서 끊기지 않도록 구성한다.
   - 메서드·상태 코드·출처(`HTTP`/`CALL`/`HTML 폼`/`STRING`)를 시각 배지로 즉시 구분하고, 검색·필터·패널 리사이즈·원클릭 복사·키보드 단축키를 기본 지원한다.
   - 로딩·분석 대기·빈 화면·오류·대형 파일 생략 상태를 명확히 안내해 사용자가 다음 행동을 바로 판단할 수 있게 한다.
3. **레거시 + 최신 웹 범용 호환성**:
   - **최신 SPA**: React/Vue/Next.js/Vite, Axios/Fetch, 서브도메인 API, GraphQL, WebSocket, 소스맵 지원
   - **레거시 SSR 웹**: JSP/Spring/PHP/ASP.NET(`.do`, `.jsp`, `.aspx`), `$.ajax`/`$.post`/`$.get`, `XMLHttpRequest`, HTML `<form>`·`<input>`·인라인 `<script>`, `x-www-form-urlencoded`, 상대경로(`urljoin`) 지원
   - 특정 사이트에 맞춘 일회성 예외 처리 대신 웹 표준과 범용 AST 전파 규칙으로 처리한다.
4. **반복 정제 루프 (Iterative Refinement Loop)**:
   - 모든 Phase는 최소 2회 이상 `설계 → 구현 → 자기 비평(UX/누락/오탐/레거시·SPA 호환/성능) → 리팩터링 → 테스트 검증` 루프를 돌며 결함을 선제적으로 제거한다.

---

## 웹 모의해커 관점의 핵심 요구 역량 (참고 도메인: `E:\Works\WebMap`)

> 기존 `E:\Works\WebMap`은 요구사항과 현실 제약을 파악하기 위한 참고 도메인으로만 활용하며, 구현 코드는 WebMap2 아키텍처에 맞게 처음부터 새로 작성한다.

1. **Chrome MV3 확장 안정성**:
   - CDP 기반 실제 전송 헤더(`wire_request_headers`), 리다이렉트 홉 정합성
   - 서브도메인 스코프(`in_capture_scope`, `co.kr` 등 2단계 ccTLD 보호)
   - 업로드 동시성 큐잉(`UPLOAD_CONCURRENCY = 4`), `record` 30초 타임아웃, `ClientDisconnect` 499 처리
2. **범용 JS/HTML 정적 분석**:
   - `Sink → Caller` N단계 데이터 흐름 전파(Axios/Fetch/jQuery/래퍼 체인/구조분해/객체 메서드)
   - 요청 파라미터 키 추출(객체 리터럴, `const` 변수, `FormData`, `URLSearchParams`, `queryFields`, HTML `<form>` 필드)
   - HTML `<form>`·`<a>`·인라인 `<script>` 분석 및 문서 원문 보기 연결
   - 대형 번들 URL·경로 문자열 상한 보호 및 서드파티 벤더(`dhtmlx`, `jquery` 등)·XML 네임스페이스 노이즈 필터링
   - `저장된 JS 다시 분석`의 전체 JS·HTML·서브도메인 재분석
3. **고속 UI 뷰어 및 오프라인 스캔**:
   - `JS 호출식만 보기`(`CALL` / `TEMPLATE`) 필터
   - 대형 JS 200 KB 윈도우 슬라이싱(전체 원문 복사 유지), 다중 포맷터(`JSON`/`JS`/`HTML`/`XML`/`Form`), PrismJS 구문 강조
   - Presidio + Betterleaks 로컬 민감정보 스캔

---

## 반복 정제 루프 운영 기준

각 Phase를 완료로 선언하기 전에 반드시 다음 루프를 **2회 이상** 수행한다.

1. **Round 1 (코어 구현 및 초기 검증)**: 모듈 설계에 맞춰 기능을 구현하고 기본 단위·통합 테스트를 통과시킨다.
2. **Round 2+ (시니어 웹 모의해커 자기 비평 & 고도화)**:
   - 직접 생성한 결과물과 UI/분석 출력을 실전 모의해킹 시나리오(난독화 SPA, 레거시 JSP/PHP 폼, 대용량 번들, 다중 서브도메인, 오탐 유발 상수) 기준으로 비판적으로 검토한다.
   - 발견된 UX 마찰, 분석 누락, 오탐, 경계 조건, 중복 코드를 개선하고 회귀 테스트를 추가해 재검증한다.

---

## Phase별 구현 계획 및 완료 기준 (DoD)

### Phase 0. 모듈화된 기반 뼈대 & CI 테스트 기반
- **목표**: 확장 가능한 백엔드·프론트엔드·테스트 골격 확립
- **범위**:
  - `backend/app/` 계층 분리(`main.py`, `settings.py`, `routers/`, `services/`, `store/`, `analyzers/`)
  - SQLite 저장소(`WAL` 모드, `synchronous=NORMAL`, `busy_timeout=5000` 기본 적용)
  - 빌드 없는 ES Module 프론트엔드(`backend/web/index.html`, `styles.css`, `js/*.js`) 및 정적 서빙
  - Chrome MV3 확장(`manifest.json`, `worker.js`, `popup.html`, `popup.js`) 및 `start.py` 런처
- **완료 기준**:
  - `python start.py` 실행 및 헬스체크 통과
  - `pytest` 기본 API·저장소·보안 검증 통과 및 `node --test` 프론트·확장 테스트 실행 가능

### Phase 1. 핵심 Recon & JS/HTML 분석 파이프라인 신규 구축
- **목표**: 레거시 SSR 웹과 최신 SPA 모두에서 동작하는 수집·분석·뷰어 코어를 백지에서 모듈형으로 완성
- **범위**:
  - 서브도메인 캡처 + 대상 `origin`별 자동 분배 저장 + 프로젝트 내 스크립트 원문 조회 경계 유지
  - **최신 + 레거시 범용 분석**: `Sink → Caller` AST, JS/HTML 파라미터 키(`const`/`FormData`/`x-www-form-urlencoded`/`<input>`/`<select>`) 추출, HTML `<form>`·`<a>`·인라인 `<script>`(`$.ajax`/`$.post`/`$.get`/`XHR`), 상대경로(`.do`, `.jsp`, `.aspx`) 정규화, 벤더 노이즈 필터, 전체 재분석
  - **사용자 중심 ES Module UI**: 빠른 소스 필터(`HTTP만`/`JS 참조도`/`JS 호출식만`/`JS 참조만`), 메서드·상태 배지, 직관적 상태·빈 화면 안내, 매끄러운 원문 점프(JS/HTML 문서), 패널 리사이즈·키보드 탐색, 경로 숨김·검토 메모 DB 영속화
  - 대형 JS 200 KB 슬라이싱(전체 복사 유지), 다중 포맷터, PrismJS 강조, 캡처 요청 시간순 뷰어
- **완료 기준**:
  - `pytest` 통합 테스트(중복, 일시중지·재개, 재시작 복원, 프로젝트 격리, 서브도메인, 파라미터 추출, 노이즈 필터, **최신 SPA + 레거시 SSR 양쪽 fixture**) 전체 통과
  - `node --test`로 포맷터·슬라이싱·필터·확장 워커 테스트 전체 통과
  - 반복 정제 루프 최소 2회(실전 모의해커 관점 자기 비평 → 개선 → 재검증) 완료

### Phase 2. 소스맵 원본 트리 & 현대 프로토콜(GraphQL · WebSocket)
- **목표**: 난독화된 SPA와 실시간 통신 앱의 가시성 확보
- **범위**:
  - **소스맵(`.map`) 원본 파일 탐색기**: 저장된 `.map`의 `sourcesContent`를 파싱해 `JS 트리`에서 원본 TS/Vue/React 파일 트리와 내용 직접 열람·검색
  - **GraphQL 지원**: `POST /graphql` 본문의 `operationName`을 파싱해 `/graphql#<operationName>` 단위로 트리·요청 분리
  - **WebSocket / SSE 프레임 수집**: CDP `Network.webSocketFrameSent/Received` 수집 및 프레임 뷰어 제공
- **완료 기준**:
  - 소스맵 `sourcesContent`, GraphQL 오퍼레이션 분리, WebSocket 프레임 저장·조회 테스트 통과

### Phase 3. 패시브 보안 감사 통합 (클라이언트 SAST + HTTP 감사 + PII/Secret)
- **목표**: Burp가 놓치는 클라이언트 취약점 및 정보노출 단서 자동 수집
- **범위**:
  - Presidio + Betterleaks 오프라인 민감정보·비밀값 스캔 설계·통합
  - **클라이언트 취약점 패시브 힌트**: Babel AST 순회 시 `innerHTML`/`dangerouslySetInnerHTML`/`v-html`, `addEventListener("message", ...)`, 동적 `location.href` Open Redirect, `eval`/`new Function`, `localStorage` 토큰 저장 위치 자동 태깅
  - **인증·보안 헤더 감사**: JWT 자동 디코딩(헤더/페이로드 표시), `HttpOnly`/`Secure`/`SameSite` 누락 쿠키, 위험한 CORS 설정, 보안 헤더 누락 요약
- **완료 기준**:
  - 각 감사 규칙별 단위·통합 테스트 통과 및 오프셋 기반 원문 강조 동작
  - 오탐/미탐 자기 비평 및 룰 튜닝 루프 최소 2회 완료

### Phase 4. 공격 표면 트리아지 & 증적 리포트 (+ 선택적 MCP)
- **목표**: 모의해킹 우선순위 정리 및 보고서 작성 시간 단축
- **범위**:
  - **자동 우선순위 태깅 & 필터**: `[미호출 API]`, `[관리자]`, `[인증]`, `[파일]`, `[IDOR 후보]`, `[401/403]` 배지 및 필터
  - **Markdown / CSV 증적 리포트 내보내기**: 검토 상태(`확인 필요`/`검토 완료`)·메모·요청/응답 요약·JS 근거·감사 결과를 Markdown 보고서로 추출
  - *(선택)* 프로젝트 DB를 읽기 전용으로 조회하는 로컬 MCP 도구 제공
- **완료 기준**:
  - 태깅·필터·Markdown 리포트 출력 통합 테스트 통과

---

## 바로 실행용 `/goal` 프롬프트 예시

### Phase 0 ~ Phase 1 시작용 (`/goal`)
```text
/goal 시니어 웹 모의해커 관점에서 사용자 중심 UI/UX와 레거시·최신 웹 범용 호환성을 갖춘 로컬 웹 모의해킹 Recon 도구 webmap2의 Phase 0~1을 백지에서 새로(Clean-Room) 설계·구축해줘.
- 기존 E:\Works\WebMap 코드를 그대로 복사·이식하지 말고, docs/ROADMAP.md와 docs/architecture.md의 계층 분리(backend routers/services/store/analyzers, web ES Modules)와 AGENTS.md 원칙에 맞게 처음부터 새롭게 작성한다.
- 최신 SPA(Vite/Next.js/React/Vue, 서브도메인, Sink→Caller)와 레거시 SSR 웹(JSP/Spring/PHP/ASP.NET, HTML form/input, 인라인 script, jQuery/XHR, 상대경로, x-www-form-urlencoded) 모두를 범용으로 지원한다.
- 사용자 중심 UI/UX(직관적 2패널 레이아웃, 메서드·상태 배지, JS 호출식만 보기 등 빠른 필터, 명확한 진행률·빈 상태 안내, 매끄러운 JS/HTML 원문 점프, 200KB 슬라이싱·포맷터·PrismJS, 경로 숨김·검토 메모 DB 영속화)를 구현한다.
- 단발 구현으로 끝내지 말고 AGENTS.md의 반복 정제 루프(설계 → 구현 → 모의해커 관점 자기 비평[UX/누락/오탐/호환성/성능] → 리팩터링 → pytest 및 node --test 검증)를 최소 2회 이상 반복해 완성도를 높여줘.
```

### Phase 2 시작용 (`/goal`)
```text
/goal docs/ROADMAP.md의 Phase 2(소스맵 sourcesContent 원본 트리 열람, GraphQL operationName 분리, WebSocket 프레임 수집·뷰어)를 시니어 웹 모의해커 관점으로 설계·구현하고, 반복 정제 루프(자기 비평 → 개선 → pytest 및 node --test 검증)를 2회 이상 수행해줘.
```

### Phase 3 시작용 (`/goal`)
```text
/goal docs/ROADMAP.md의 Phase 3(Presidio + Betterleaks 통합, 클라이언트 SAST 힌트, JWT·쿠키·CORS 패시브 감사 탭)을 설계·구현하고, 오탐/누락 중심의 반복 정제 루프와 pytest/node --test 검증을 2회 이상 수행해줘.
```

### Phase 4 시작용 (`/goal`)
```text
/goal docs/ROADMAP.md의 Phase 4(공격 표면 자동 태깅·필터, Markdown 증적 리포트 내보내기)를 실전 보고서 품질 기준으로 설계·구현하고, 반복 정제 루프와 통합 테스트 검증을 완료해줘.
```
