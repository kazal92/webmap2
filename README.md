# WebMap2

**WebMap2**는 Burp Suite와 완전히 분리·병행하여 사용하는 **로컬 웹 모의해킹 Recon · JS/HTML 정적 분석 워크벤치**입니다.  
Chrome Manifest V3 확장(`chrome-capture-extension`)으로 브라우징 중 오가는 HTTP 트래픽·JS 번들·HTML 문서·소스맵·WebSocket/SSE 프레임을 로컬 SQLite(WAL) 프로젝트 DB에 수집하고, Burp가 놓치기 쉬운 **JS 숨은 API(`CALL`/`TEMPLATE`), 요청 파라미터 키, 소스맵 원본 트리, 민감정보(PII/Secret), 클라이언트/패시브 보안 단서**를 발굴·정리합니다.

> 외부 서버로 데이터를 전송하거나 점검 대상에 능동 공격/스캔 요청을 보내지 않고 100% 로컬 오프라인으로 동작합니다.

---

## Burp Suite와의 역할 분담

| 구분 | Burp Suite | WebMap2 |
|---|---|---|
| 능동 요청·변조·퍼징 | Proxy, Repeater, Intruder, Scanner | **전송하지 않음** (패시브 수집 + 로컬 정적 분석) |
| 공격 표면 발굴 | 실제 전송된 HTTP 요청 위주 | **JS 미호출 API(`CALL`/`TEMPLATE`), 파라미터 키, HTML `<form>`/`HTMX`, SPA 라우터, 소스맵 원본** |
| 클라이언트·패시브 감사 | 제한적 | **DOM XSS / Open Redirect / postMessage / JWT / 쿠키 / CORS / PII / Secret 통합 감사** |
| 점검 관리·증적 | 프로젝트 파일 메모 | **자동 위험 태그(`ADMIN`/`AUTH`/`IDOR`/`FILE`), DB 영속 숨김·검토 메모, MD/CSV/JSON 리포트** |

---

## 주요 기능

### 1. Chrome MV3 CDP 캡처 & 프로젝트 DB
- **실제 전송 헤더 확보**: `chrome.debugger` CDP를 통해 `wire_request_headers`, 리다이렉트 홉, 응답 본문, WebSocket/SSE 프레임을 수집합니다.
- **서브도메인 자동 분배**: 2단계 ccTLD(`.co.kr`, `.com.au` 등)를 보호하는 스코프 판별로 대상 Origin별 경로를 자동 분리 저장합니다.
- **SPA 화면 전환 연동**: HTML 문서 요청이 없는 React/Vue/Next SPA 화면 이동(`history.pushState`/HashRouter)까지 메뉴명과 트리거별 호출 API(`메뉴 · 화면맵`)로 기록합니다.
- **프로젝트 관리**: 팝업 드롭다운 선택·생성·수정·삭제 및 프로젝트별 독립 `.sqlite3` 저장

### 2. 범용 JS · HTML 정적 분석 (최신 SPA + 레거시 SSR)
- **Babel AST `Sink → Caller` 추적** ([js-analysis.cjs](backend/app/analyzers/js-analysis.cjs)):
  - `fetch` (`new Request` 포함), `axios` (`axios.create({ baseURL })`, 스토어/구조분해/객체·클래스 래퍼), `ky` (`ky.create`/`extend`), `ofetch`/`$fetch`/`useFetch`, `superagent`, `got`, Angular `this.http.*`, `$.ajax`/`$.post`/`$.get`, `XMLHttpRequest.open`+`send`, `navigator.sendBeacon`
  - `new WebSocket(...)` / `new EventSource(...)`, `location.href`/`location.assign`/`window.open`, `*.action=` 및 `$('#frm').attr('action', ...)` 동적 폼
  - React/Vue 중첩 라우터(`{ path, children }`), Next.js `_buildManifest.js` (`sortedPages`), N-hop 래퍼 호출부 역전파 및 파라미터 키(`Object`, `FormData`, `URLSearchParams`, `query`) 추출
- **HTML/SSR 파싱** ([html_analyzer.py](backend/app/analyzers/html_analyzer.py)):
  - `<form>`/`<input>`/`<button formaction>`, `HTMX` (`hx-get`/`hx-post`/... + `hx-vals`), `data-url`/`data-action`, 인라인 `onclick`/`javascript:`, `<script id="__NEXT_DATA__">` 등 하이드레이션 JSON, 인라인 `<script>` 분석
- **템플릿↔구체 경로 병합 & 화면 라우트 분리** ([route_store.py](backend/app/store/route_store.py)):
  - `/{lang}/...`와 `/ko/...`처럼 동일 패턴의 템플릿/구체 경로를 1줄로 병합하고(`/me`, `/admin`, `/login` 등 예약어 예외 보호), 실제 방문 시 `UNINVOKED(미호출)`를 자동 해제합니다.
  - 프론트엔드 라우터(`ROUTE`) 경로를 **`화면`** 칩 및 **`화면 제외`** 토글로 백엔드 API와 분리해 탐색할 수 있습니다.

### 3. 8개 워크벤치 탭 & 분석 뷰어
1. **인스펙터**: 좌측 목록/트리 전환, 경로/위험도/상태/메서드 정렬, 소스·태그 필터, 추정 Raw HTTP/cURL 생성, 매칭된 실제 경로 카드, 미니파이 JS `±15줄 보기`(UTF-16 오프셋 보정)
2. **메뉴 · 화면맵**: 화면/메뉴 트리별 트리거·호출 API, 공유(공통) API 숨김 연동
3. **JS · HTML 원문**: 200 KB 가상 윈도우 슬라이싱(전체 원문 복사 지원), DevTools 스타일 웹 워커 Pretty Formatter, PrismJS 구문 강조, 소스맵(`.js.map`) 원본 파일 트리 탐색
4. **캡처 목록**: 시간순 리스트/트리/세션 비교(`diff`), 스크립트 정적 분석 상태·진행률 표시
5. **WS · SSE 프레임**: 실시간 프레임 페이로드 포맷터·검색
6. **패시브 감사**: DOM XSS, `postMessage`, Open Redirect, JWT, 쿠키/CORS/보안 헤더, PII, Secret(`Betterleaks`) 통합 탐지 및 트리아지(`open`/`confirmed`/`ignored`)
7. **그래프**: Cytoscape 기반 화면 흐름(`screen_flow`) / JS 호출(`js_surface`) 그래프, 1-hop 포커스 및 접기/펼치기
8. **리포트**: Markdown 미리보기, 메뉴구조도 CSV, 라우트 CSV/JSON 내보내기

---

## 빠른 시작

### 요구 사항
- **Python 3.12+**
- **Node.js 18+** (`js-analysis.cjs` Babel AST 분석 및 프론트엔드/확장 벤더 자산용)

### 1. 설치 및 실행

```powershell
# 1) Python 의존성 설치
pip install -r requirements.txt

# 2) Node 의존성 확인/설치 (생략해도 python start.py 실행 시 자동 설치 시도)
cd backend
npm install
cd ..

# 3) 환경 점검
python start.py --check

# 4) 로컬 서버 실행 (기본 주소: http://127.0.0.1:9000)
python start.py
```

같은 네트워크/모바일에서 접속해야 할 경우:

```powershell
python start.py --host 0.0.0.0 --port 9000
```

> `python start.py`는 시작 시 `backend/node_modules`(`@babel/parser`, `@babel/traverse`, `cytoscape`, `prismjs`) 누락 여부를 점검해 자동으로 `npm install`을 시도합니다. 수동 관리를 원하면 `python start.py --no-auto-install`을 사용하세요.

### 2. Chrome 확장 프로그램 설치 및 연동
1. Chrome에서 `chrome://extensions` 열기 → 우측 상단 **개발자 모드** 활성화
2. **압축해제된 확장 프로그램을 로드합니다** 클릭 → [chrome-capture-extension](chrome-capture-extension) 폴더 선택
3. 확장 팝업에서 서버 주소(기본 `http://127.0.0.1:9000`), 프로젝트 선택(또는 생성), 대상 URL 및 `서브도메인 포함` 여부 설정 후 **캡처 시작** 클릭
4. 대상 웹 사이트를 탐색한 뒤 WebMap2 대시보드에서 경로·JS 근거 확인 (필요 시 상단 **`재분석`** 또는 **`전체 재분석`** 으로 저장된 모든 Origin 일괄 재분석 가능)

---

## 설정 (`config.toml` / 환경변수)

[config.example.toml](config.example.toml)을 프로젝트 루트의 `config.toml`로 복사해 커스터마이징할 수 있습니다.

```toml
[server]
host = "127.0.0.1"
port = 9000

[storage]
projects_dir = "./projects"

[analysis]
node_bin = "node"
timeout_sec = 20
max_body_bytes = 5242880
max_js_url_strings = 2000
```

- `WEBMAP_CONFIG`: 사용할 TOML 설정 파일 경로 지정
- `WEBMAP_CHROME_PROJECTS`: 프로젝트 `.sqlite3` 저장 디렉터리 오버라이드

---

## 키보드 단축키

- `[`: 좌측 경로 패널 열기/닫기
- `1` ~ `8`: 상단 8개 탭 전환
- `/`: 경로 검색창 포커스
- `j` / `k`: 다음/이전 경로 이동

---

## 디렉터리 구조

```text
webmap2/
├── AGENTS.md                        # 개발 지침 및 반복 정제 원칙
├── README.md                        # 프로젝트 안내
├── config.example.toml              # 서버/저장소/분석 설정 예시
├── requirements.txt                 # Python 의존성
├── start.py                         # 로컬 런처 진입점
├── docs/
│   ├── ROADMAP.md                   # Phase 0 ~ 4 로드맵
│   └── architecture.md              # 계층 구조 및 SQLite 스키마 설계
├── backend/
│   ├── package.json                 # Node 의존성 (@babel/*, cytoscape, prismjs)
│   ├── app/
│   │   ├── launcher.py              # CLI 실행기 및 Node 패키지 점검/자동 설치
│   │   ├── launcher_config.py       # TOML + 환경변수 설정 로더
│   │   ├── main.py                  # FastAPI 앱 팩토리 및 정적 UI 서빙
│   │   ├── settings.py              # Origin/2단계 ccTLD 스코프 유틸
│   │   ├── routers/                 # capture, sessions, sites, audit, projects
│   │   ├── services/                # capture_session, reanalyze, report_service
│   │   ├── store/                   # sqlite_base, project_store, route_store, script_store, page_store, audit_store, graph_store
│   │   └── analyzers/               # js-analysis.cjs, js_parser, html_analyzer, route_catalog, triage, http_audit, http_privacy, betterleaks, graphql, sourcemap, resources
│   ├── web/                         # 빌드 없는 ES Module UI (index.html, styles.css, js/*.js)
│   └── tests/                       # pytest + node --test 테스트 스위트
└── chrome-capture-extension/        # Chrome Manifest V3 캡처 확장 (manifest.json, worker.js, popup.html/js)
```

---

## 테스트 실행

저장소 루트에서 실행합니다(테스트는 임시 디렉터리와 로컬 fixture만 사용하며 외부 네트워크 요청을 보내지 않습니다).

```powershell
# 백엔드 단위·통합 테스트 (pytest)
python -m pytest backend

# 프론트엔드 포맷터/필터/트리 및 Chrome 확장 워커 단위 테스트 (Node.js)
node --test backend/tests/*.cjs
```

---

## 관련 문서

- 아키텍처 및 SQLite 스키마: [docs/architecture.md](docs/architecture.md)
- 마스터 로드맵: [docs/ROADMAP.md](docs/ROADMAP.md)
- 개발 가이드 및 검증 규칙: [AGENTS.md](AGENTS.md)
