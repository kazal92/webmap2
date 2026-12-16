"""HTML analyzer for legacy SSR & hybrid apps (<form>, <a>, inline <script>)."""

from __future__ import annotations

from bisect import bisect_right
from html.parser import HTMLParser
from typing import Any

from .js_parser import analyze_js_code
from .route_catalog import is_noise_target, resolve_target_url

_JS_SCRIPT_TYPES = frozenset(
    {
        "",
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
        "text/ecmascript",
        "application/ecmascript",
        "module",
    }
)
_VOID_HTML_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_HIDDEN_HEADING_CLASSES = frozenset({"logo", "hide-txt", "sr-only", "visually-hidden", "blind", "a11y-hidden", "offscreen"})


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _offset_for_pos(starts: list[int], line: int, col: int, length: int) -> int:
    if line < 1:
        return 0
    idx = min(line - 1, len(starts) - 1)
    return min(length, starts[idx] + max(0, col))


def _line_col_for_offset(starts: list[int], offset: int) -> tuple[int, int]:
    idx = max(0, bisect_right(starts, offset) - 1)
    return idx + 1, max(0, offset - starts[idx])


class _WebMapHtmlParser(HTMLParser):
    def __init__(self, html_text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.html_text = html_text
        self.starts = _line_starts(html_text)
        self.forms: list[dict[str, Any]] = []
        self.links: list[dict[str, Any]] = []
        self.inline_scripts: list[dict[str, Any]] = []
        self.sast_hints: list[dict[str, Any]] = []
        self.external_inputs: list[tuple[str, str]] = []  # (form_id, field_name)
        self.page_title: str = ""
        self.page_heading: str = ""
        self._best_heading_rank: int = 99
        self._main_depth: int = 0
        self._landmark_depth: int = 0
        self._form_stack: list[dict[str, Any]] = []
        self._in_title = False
        self._title_buf: list[str] = []
        self._in_heading = False
        self._heading_tag: str = ""
        self._heading_rank: int = 99
        self._heading_tag_stack: list[tuple[str, bool]] = []
        self._heading_buf: list[str] = []
        self._in_button = False
        self._button_buf: list[str] = []
        self._button_form_entry: dict[str, Any] | None = None
        self._in_script = False
        self._script_is_js = False
        self._script_has_src = False
        self._script_buf: list[str] = []
        self._script_tag_end_offset: int = 0

    def _cur_offset(self) -> int:
        line, col = self.getpos()
        return _offset_for_pos(self.starts, line, col, len(self.html_text))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        line, col = self.getpos()
        start_off = _offset_for_pos(self.starts, line, col, len(self.html_text))
        tag_text = self.get_starttag_text() or ""
        end_off = min(len(self.html_text), start_off + len(tag_text))

        if "v-html" in attr_map:
            end_line, end_col = _line_col_for_offset(self.starts, end_off)
            self.sast_hints.append(
                {
                    "category": "sast",
                    "rule_id": "vue_v_html",
                    "severity": "medium",
                    "title": "Vue v-html 원시 HTML 바인딩",
                    "detail": "신뢰할 수 없는 데이터가 v-html로 바인딩되면 DOM XSS가 발생할 수 있습니다.",
                    "line": line,
                    "col": col,
                    "end_line": end_line,
                    "end_col": end_col,
                    "start_offset": start_off,
                    "end_offset": end_off,
                    "snippet": tag_text.strip()[:240],
                }
            )

        if self._in_heading and t not in _VOID_HTML_TAGS:
            classes = {c.lower() for c in attr_map.get("class", "").split() if c}
            is_hidden_child = (
                attr_map.get("aria-hidden", "").strip().lower() == "true"
                or bool(classes & _HIDDEN_HEADING_CLASSES)
            )
            self._heading_tag_stack.append((t, is_hidden_child))

        if t == "main":
            self._main_depth += 1
            return

        if t in {"header", "nav", "footer", "aside"}:
            self._landmark_depth += 1
            return

        if t == "title" and not self.page_title:
            self._in_title = True
            self._title_buf = []
            return

        if t in {"h1", "h2"}:
            classes = {c.lower() for c in attr_map.get("class", "").split() if c}
            is_hidden_or_logo = (
                attr_map.get("aria-hidden", "").strip().lower() == "true"
                or bool(classes & _HIDDEN_HEADING_CLASSES)
            )
            if self._main_depth > 0 and self._landmark_depth == 0:
                rank = 0 if t == "h1" else 1
            elif self._landmark_depth == 0:
                rank = 2 if t == "h1" else 3
            else:
                rank = 4 if t == "h1" else 5
            if not is_hidden_or_logo and rank < self._best_heading_rank:
                self._in_heading = True
                self._heading_tag = t
                self._heading_rank = rank
                self._heading_tag_stack = []
                self._heading_buf = []
            return

        if t == "form":
            form_entry = {
                "id": attr_map.get("id", "").strip(),
                "action": attr_map.get("action", "").strip(),
                "method": (attr_map.get("method", "GET") or "GET").strip().upper(),
                "enctype": attr_map.get("enctype", "").strip().lower(),
                "fields": [],
                "submit_label": "",
                "line": line,
                "col": col,
                "start_offset": start_off,
                "end_offset": end_off,
                "snippet": tag_text.strip()[:240],
            }
            self.forms.append(form_entry)
            self._form_stack.append(form_entry)
            return

        if t in {"input", "select", "textarea", "button"}:
            name = attr_map.get("name", "").strip()
            input_type = attr_map.get("type", "").strip().lower()
            if t == "input" and input_type == "submit" and self._form_stack:
                val = attr_map.get("value", "").strip()
                if val and not self._form_stack[-1]["submit_label"]:
                    self._form_stack[-1]["submit_label"] = " ".join(val.split())[:60]
            if name and input_type not in {"submit", "reset", "button", "image"}:
                form_ref = attr_map.get("form", "").strip()
                if form_ref:
                    self.external_inputs.append((form_ref, name))
                elif self._form_stack:
                    self._form_stack[-1]["fields"].append(name)
            # Support HTML5 <button formaction="..." formmethod="...">
            formaction = attr_map.get("formaction", "").strip()
            target_form_for_btn = self._form_stack[-1] if self._form_stack else None
            if formaction:
                form_method = (attr_map.get("formmethod", "") or "POST").strip().upper()
                parent_fields = list(self._form_stack[-1]["fields"]) if self._form_stack else []
                fa_entry = {
                    "id": "",
                    "action": formaction,
                    "method": form_method,
                    "enctype": attr_map.get("formenctype", "").strip().lower(),
                    "fields": parent_fields,
                    "submit_label": "",
                    "line": line,
                    "col": col,
                    "start_offset": start_off,
                    "end_offset": end_off,
                    "snippet": tag_text.strip()[:240],
                }
                self.forms.append(fa_entry)
                target_form_for_btn = fa_entry
            if t == "button":
                btype = input_type or "submit"
                if btype == "submit" and target_form_for_btn is not None:
                    self._in_button = True
                    self._button_buf = []
                    self._button_form_entry = target_form_for_btn
            return

        if t == "a":
            href = attr_map.get("href", "").strip()
            if href:
                end_line, end_col = _line_col_for_offset(self.starts, end_off)
                self.links.append(
                    {
                        "href": href,
                        "line": line,
                        "col": col,
                        "end_line": end_line,
                        "end_col": end_col,
                        "start_offset": start_off,
                        "end_offset": end_off,
                        "snippet": tag_text.strip()[:240],
                    }
                )
            return

        if t == "iframe" or t == "frame":
            src = attr_map.get("src", "").strip()
            if src:
                end_line, end_col = _line_col_for_offset(self.starts, end_off)
                self.links.append(
                    {
                        "href": src,
                        "line": line,
                        "col": col,
                        "end_line": end_line,
                        "end_col": end_col,
                        "start_offset": start_off,
                        "end_offset": end_off,
                        "snippet": tag_text.strip()[:240],
                    }
                )
            return

        if t == "meta":
            if attr_map.get("http-equiv", "").strip().lower() == "refresh":
                content = attr_map.get("content", "")
                for part in content.split(";"):
                    p = part.strip()
                    if p.lower().startswith("url="):
                        target = p[4:].strip().strip("\"'")
                        if target:
                            end_line, end_col = _line_col_for_offset(self.starts, end_off)
                            self.links.append(
                                {
                                    "href": target,
                                    "line": line,
                                    "col": col,
                                    "end_line": end_line,
                                    "end_col": end_col,
                                    "start_offset": start_off,
                                    "end_offset": end_off,
                                    "snippet": tag_text.strip()[:240],
                                }
                            )
            return

        if t == "script":
            stype = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            has_src = "src" in attr_map and bool(attr_map.get("src", "").strip())
            self._in_script = True
            self._script_is_js = stype in _JS_SCRIPT_TYPES
            self._script_has_src = has_src
            self._script_buf = []
            self._script_tag_end_offset = end_off

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "main" and self._main_depth > 0:
            self._main_depth -= 1
            return
        if t in {"header", "nav", "footer", "aside"} and self._landmark_depth > 0:
            self._landmark_depth -= 1
            return
        if t == "title" and self._in_title:
            txt = " ".join("".join(self._title_buf).split())
            if txt and not self.page_title:
                self.page_title = txt[:160]
            self._in_title = False
            self._title_buf = []
            return
        if self._in_heading:
            if t == self._heading_tag:
                txt = " ".join("".join(self._heading_buf).split())
                if txt and txt.lower() != "logo" and self._heading_rank < self._best_heading_rank:
                    self.page_heading = txt[:160]
                    self._best_heading_rank = self._heading_rank
                self._in_heading = False
                self._heading_tag = ""
                self._heading_rank = 99
                self._heading_tag_stack = []
                self._heading_buf = []
                return
            for idx in range(len(self._heading_tag_stack) - 1, -1, -1):
                if self._heading_tag_stack[idx][0] == t:
                    del self._heading_tag_stack[idx:]
                    break
        if t == "button" and self._in_button:
            txt = " ".join("".join(self._button_buf).split())
            if txt and self._button_form_entry is not None and not self._button_form_entry.get("submit_label"):
                self._button_form_entry["submit_label"] = txt[:60]
            self._in_button = False
            self._button_buf = []
            self._button_form_entry = None
            return
        if t == "form" and self._form_stack:
            self._form_stack.pop()
            return
        if t == "script" and self._in_script:
            raw_code = "".join(self._script_buf)
            if self._script_is_js and not self._script_has_src and raw_code.strip():
                body_start = self._script_tag_end_offset
                # Verify exact body slice inside html_text if possible
                probe = self.html_text.find(raw_code, max(0, body_start - 4))
                if probe != -1:
                    body_start = probe
                start_line, start_col = _line_col_for_offset(self.starts, body_start)
                self.inline_scripts.append(
                    {
                        "code": raw_code,
                        "body_start_offset": body_start,
                        "body_start_line": start_line,
                        "body_start_col": start_col,
                    }
                )
            self._in_script = False
            self._script_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
        if self._in_title:
            self._title_buf.append(data)
        if self._in_heading and not any(hidden for _, hidden in self._heading_tag_stack):
            self._heading_buf.append(data)
        if self._in_button:
            self._button_buf.append(data)


def analyze_html_document(
    html_text: str,
    *,
    page_url: str,
    node_bin: str = "node",
    timeout_sec: int = 20,
    max_string_refs: int = 300,
) -> dict[str, Any]:
    """Analyze an HTML document for forms, links, and inline `<script>` JS calls."""
    if not html_text or not html_text.strip():
        return {
            "refs": [],
            "strings": [],
            "sast_hints": [],
            "page_meta": {"title": "", "heading": ""},
            "stats": {"form_count": 0, "inline_scripts": 0, "limited": False},
        }

    parser = _WebMapHtmlParser(html_text)
    parser.feed(html_text)
    parser.close()

    # Attach external inputs linked via form="id"
    by_form_id = {f["id"]: f for f in parser.forms if f.get("id")}
    for form_id, field_name in parser.external_inputs:
        if form_id in by_form_id:
            by_form_id[form_id]["fields"].append(field_name)

    starts = parser.starts
    refs: list[dict[str, Any]] = []
    strings: list[dict[str, Any]] = []

    for form in parser.forms:
        action = form["action"] or page_url
        if is_noise_target(action) and action != page_url:
            continue
        method = form["method"] if form["method"] in {"GET", "POST", "PUT", "DELETE", "PATCH"} else "GET"
        fields = sorted(set(form["fields"]))
        end_line, end_col = _line_col_for_offset(starts, form["end_offset"])
        refs.append(
            {
                "ref_kind": "FORM",
                "method": method,
                "raw_target": action,
                "base_url": page_url,
                "fields": fields if method != "GET" else [],
                "query_fields": fields if method == "GET" else [],
                "submit_label": form.get("submit_label", ""),
                "callee": f"form[{form['enctype'] or 'urlencoded'}]",
                "confidence": "high",
                "line": form["line"],
                "col": form["col"],
                "end_line": end_line,
                "end_col": end_col,
                "start_offset": form["start_offset"],
                "end_offset": form["end_offset"],
                "snippet": form["snippet"],
            }
        )

    for link in parser.links:
        href = link["href"]
        resolved = resolve_target_url(href, page_url=page_url)
        if is_noise_target(href) and is_noise_target(resolved):
            continue
        if len(strings) >= max_string_refs:
            break
        strings.append(
            {
                "ref_kind": "STRING",
                "method": "GET",
                "raw_target": href,
                "base_url": page_url,
                "fields": [],
                "query_fields": [],
                "callee": "a[href]",
                "confidence": "low",
                "line": link["line"],
                "col": link["col"],
                "end_line": link["end_line"],
                "end_col": link["end_col"],
                "start_offset": link["start_offset"],
                "end_offset": link["end_offset"],
                "snippet": link["snippet"],
            }
        )

    any_limited = False
    sast_hints: list[dict[str, Any]] = list(parser.sast_hints)
    for inline in parser.inline_scripts:
        res = analyze_js_code(
            inline["code"],
            url=page_url,
            node_bin=node_bin,
            timeout_sec=timeout_sec,
            max_string_refs=max_string_refs,
        )
        if res.get("stats", {}).get("limited"):
            any_limited = True
        base_off = inline["body_start_offset"]
        base_line = inline["body_start_line"]
        base_col = inline["body_start_col"]

        for item in res.get("refs", []):
            refs.append(_remap_inline_item(item, base_off, base_line, base_col, page_url))
        for item in res.get("strings", []):
            if len(strings) >= max_string_refs:
                any_limited = True
                break
            strings.append(_remap_inline_item(item, base_off, base_line, base_col, page_url))
        for item in res.get("sast_hints", []):
            sast_hints.append(_remap_inline_item(item, base_off, base_line, base_col, page_url))

    return {
        "refs": refs,
        "strings": strings,
        "sast_hints": sast_hints,
        "page_meta": {
            "title": parser.page_title,
            "heading": parser.page_heading,
        },
        "stats": {
            "form_count": len(parser.forms),
            "inline_scripts": len(parser.inline_scripts),
            "sast_count": len(sast_hints),
            "limited": any_limited,
        },
    }


def _remap_inline_item(
    item: dict[str, Any],
    base_off: int,
    base_line: int,
    base_col: int,
    page_url: str,
) -> dict[str, Any]:
    mapped = dict(item)
    rel_line = int(item.get("line", 1))
    rel_end_line = int(item.get("end_line", rel_line))
    mapped["line"] = base_line + rel_line - 1
    mapped["end_line"] = base_line + rel_end_line - 1
    mapped["col"] = (base_col + int(item.get("col", 0))) if rel_line == 1 else int(item.get("col", 0))
    mapped["end_col"] = (
        (base_col + int(item.get("end_col", 0))) if rel_end_line == 1 else int(item.get("end_col", 0))
    )
    mapped["start_offset"] = base_off + int(item.get("start_offset", 0))
    mapped["end_offset"] = base_off + int(item.get("end_offset", 0))
    if not mapped.get("base_url"):
        mapped["base_url"] = page_url
    return mapped
