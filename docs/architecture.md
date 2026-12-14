# WebMap2 아키텍처 설계

WebMap2는 기존 코드를 복사하지 않고 **시니어 웹 모의해커의 실전 작업 동선을 기준으로 백지에서 새로 설계(Clean-Room Redesign)**하며, **단일 파일 비대화를 방지하고 계층별 책임과 테스트 경계를 명확히 분리**하는 것을 목표로 합니다. 모든 계층은 `설계 → 구현 → 자기 비평 → 개선 → 검증`의 반복 정제 루프를 통해 점진적으로 고도화합니다.

---

## 1. 목표 디렉터리 구조

```text
webmap2/
├── AGENTS.md
├── README.md
├── start.py
├── requirements.txt
├── config.example.toml
├── docs/
│   ├── ROADMAP.md
│   └── architecture.md
├── projects/                            # 프로젝트별 SQLite 저장소 (.gitignore)
├── chrome-capture-extension/            # Chrome MV3 확장
│   ├── manifest.json
│   ├── worker.js                        # CDP 캡처, 서브도메인 스코프, 동시성 4 큐잉
│   ├── popup.html
│   └── popup.js
└── backend/
    ├── package.json                     # @babel/parser, @babel/traverse, @jridgewell/trace-mapping, cytoscape, prismjs
    ├── pyproject.toml                   # Python >= 3.12, pytest 설정
    ├── app/
    │   ├── __init__.py
    │   ├── __main__.py
    │   ├── main.py                      # create_app(): Host/Origin/Loopback/x-webmap-action 미들웨어
    │   ├── settings.py                  # 설정, origin/site_domain/in_capture_scope
    │   ├── launcher.py / launcher_config.py
    │   ├── routers/
    │   │   ├── capture.py               # /api/v1/chrome/capture/* (확장 전용 HMAC 검증)
    │   │   ├── sessions.py              # /api/v1/chrome/sessions/* (라이브 세션)
    │   │   ├── sites.py                 # /api/v1/chrome/sites/* (저장된 사이트·라우트·스크립트·재분석)
    │   │   ├── audit.py                 # 민감정보·JWT·헤더·클라이언트 SAST 감사 API
    │   │   └── projects.py              # 프로젝트 생성·삭제·내보내기·설정 API
    │   ├── services/
    │   │   ├── capture_session.py       # Capture 상태 머신, 스냅샷/아카이브 스케줄링
    │   │   ├── reanalyze.py             # 저장된 JS/HTML 전체 재분석 오케스트레이션
    │   │   └── report.py                # CSV / Markdown 증적 리포트 생성
    │   ├── analyzers/
    │   │   ├── js-analysis.cjs          # Babel AST (Sink→Caller, 파라미터 키, SAST 힌트)
    │   │   ├── js_parser.py             # Node 서브프로세스 래퍼
    │   │   ├── html_analyzer.py         # <form>, <a>, 인라인 <script>, 입력 필드 추출
    │   │   ├── route_catalog.py         # URL 결합, 경로 템플릿 정규화, 벤더/노이즈 필터
    │   │   ├── sourcemap.py             # .map 해석 및 sourcesContent 트리 추출
    │   │   ├── http_audit.py            # JWT 디코딩, 쿠키·CORS·보안 헤더 패시브 감사
    │   │   ├── http_privacy.py          # Presidio PII 탐지 및 원문 오프셋 매핑
    │   │   ├── betterleaks.py           # Betterleaks 설치·체크섬 검증·시크릿 스캔
    │   │   └── resources.py             # 정적 자산 경로 판별
    │   └── store/
    │       ├── sqlite_base.py           # WAL/NORMAL/busy_timeout 연결 관리 및 스키마 초기화
    │       ├── project_store.py         # 프로젝트 메타·마이그레이션·삭제
    │       ├── route_store.py           # 라우트·레코드·숨김·태그·검토 메모 영속화
    │       ├── script_store.py          # 스크립트·소스맵·문자열·런타임 링크
    │       └── audit_store.py           # 프라이버시·시크릿·패시브 감사 결과 및 캐시
    ├── web/                             # 빌드 없는 네이티브 ES Module 프론트엔드
    │   ├── index.html
    │   ├── styles.css
    │   └── js/
    │       ├── main.js                  # 부트스트랩, 라우팅/탭 전환, 폴링
    │       ├── api.js                   # fetch 래퍼 (x-webmap-action 헤더, 에러 처리)
    │       ├── state.js                 # 프로젝트/사이트/세션 상태 스토어
    │       ├── format.js                # JSON/JS/HTML/XML/Form 포맷터, 200KB 슬라이싱, remapRange
    │       ├── highlight.js             # PrismJS 구문 강조 및 마크 병합
    │       ├── tree.js                  # 경로 트리, 소스/우선순위 필터, 경로 숨김/내보내기
    │       ├── inspector.js             # HTTP 나란히 보기, 복사, 파라미터·검토 메모
    │       ├── scripts.js               # JS 트리, JS 문자열, 소스맵 원본 트리 뷰어
    │       ├── graph.js                 # Cytoscape 그래프 뷰어
    │       ├── audit.js                 # 민감정보(Presidio/Betterleaks) 및 패시브 감사 탭
    │       └── capture_list.js          # 시간순 캡처 요청 목록 뷰어
    └── tests/
        ├── test_capture_and_store.py
        ├── test_js_html_analysis.py
        ├── test_audit_and_privacy.py
        ├── chrome-capture-worker.cjs    # node --test: 확장 워커 단위 테스트
        └── web-format.cjs               # node --test: 포맷터·슬라이싱·필터 단위 테스트
```

---

## 2. 프론트엔드 UI/UX 설계 원칙 (`backend/web/`)

- **작업 흐름 중심 레이아웃**: 왼쪽 탐색 패널(검색·빠른 필터 칩·트리) ↔ 오른쪽 인스펙터(HTTP 나란히·JS 근거·파라미터·검토 메모) 전환 시 스크롤과 컨텍스트를 보존하고, 드래그·키보드로 패널 너비를 조절할 수 있게 한다.
- **시각적 정보 계층**: HTTP 메서드, 상태 코드(2xx/3xx/4xx/5xx), 출처(`HTTP`/`CALL`/`HTML 폼`/`STRING`), 우선순위 배지를 색상·라벨로 분리해 한눈에 식별한다.
- **명확한 피드백**: 캡처 진행률, JS 분석 대기/일부 생략(`limited`), 대형 파일 200 KB 슬라이싱 안내(`전체 보기` 전환), 빈 상태 가이드 문구를 일관되게 제공한다.
- **매끄러운 원문 점프**: 경로 상세의 `JS 근거`·`HTML 폼`·`민감정보` 어디서든 클릭 한 번으로 해당 JS 청크 또는 HTML 문서 원문의 정확한 줄·컬럼으로 이동·강조한다.

---

## 3. 레거시 + 최신 웹 범용 분석 파이프라인 (`backend/app/analyzers/`)

- **단일 정규화 모델**: 최신 SPA 번들에서 나온 호출식과 레거시 SSR 문서에서 나온 호출·폼을 모두 동일한 라우트·참조 스키마(`origin`, `path`, `method`, `kind`, `fields`, `location`)로 정규화해 UI와 DB가 방식에 관계없이 일관되게 동작하도록 한다.
- **최신 SPA 대응**: Babel AST 기반 `Sink → Caller` N단계 전파, 구조분해/객체 메서드 래퍼, `const`/`FormData`/`URLSearchParams` 파라미터 키, 서브도메인 `baseURL` 결합, 소스맵(`sourcesContent`) 해석
- **레거시 SSR 대응**: `HTMLParser` 기반 `<form action method>` + `<input>`/`<select>`/`<textarea>` 필드 추출, 인라인 `<script>`(`$.ajax`, `$.post`, `$.get`, `XMLHttpRequest`) 추출 및 HTML 줄 번호 보정, 상대경로(`.do`, `.jsp`, `.aspx`) 및 `x-www-form-urlencoded` 본문 파싱

---

## 4. 데이터 흐름 및 저장 설계 (SQLite WAL)

1. **캡처 및 즉시 저장**:
   - Chrome 확장은 `UPLOAD_CONCURRENCY = 4` 큐를 통해 `POST /api/v1/chrome/capture/{sid}/record`로 요청·응답을 전송합니다.
   - 백엔드는 `in_capture_scope()` 검증 후 대상 `origin`에 해당하는 `chrome_sites`에 HTTP 원문과 스크립트를 즉시 기록합니다.
   - 모든 SQLite 연결은 `WAL` 저널 모드, `synchronous=NORMAL`, `busy_timeout=5000`을 기본으로 사용해 WSL `/mnt/c`와 Windows 양쪽에서 잠금 경합을 최소화합니다.
2. **비동기 분석 및 재분석**:
   - JS 청크·소스맵·HTML 문서는 백그라운드에서 `analyzers/`를 거쳐 `chrome_routes`, `chrome_locations`, `chrome_scripts.analysis`에 저장됩니다.
   - 프로젝트 내 다른 서브도메인 JS에서 추출된 호출 근거도 같은 프로젝트 내 스크립트 원문 조회(`script()`)가 가능하되, 타 프로젝트 및 무관한 사이트 격리를 유지합니다.
3. **영속화 범위 확장**:
   - 요청별 검토 메모(`chrome_reviews`) 외에 **경로 숨김 여부(`hidden`)**, **자동/수동 태그(`tags`)**, **패시브 감사 결과**를 SQLite에 함께 저장해 브라우저나 PC가 바뀌어도 작업 내역을 그대로 복원합니다.

---

## 5. 보안 모델

- **로컬 바인딩 및 Host 검증**: `valid_host_header()`로 DNS 리바인딩 차단, 캡처 API는 루프백 클라이언트만 허용
- **확장 인증**: `chrome-extension://[a-p]{32}` Origin 검증 + `browser_token` HMAC 상수 시간 비교
- **CSRF 방어**: UI의 모든 쓰기 요청(`POST`, `PATCH`, `DELETE`)은 동일 Origin 및 `x-webmap-action`(`sync` / `review`) 헤더를 필수 검증
- **원문 안전 렌더링**: 프론트엔드는 `innerHTML` 대신 `DocumentFragment`와 `textContent` 기반 DOM 조립으로 캡처된 악성 HTML/JS 실행(XSS) 차단
