/**
 * Safe DOM-only PrismJS syntax highlighter and HTTP Raw message highlighter.
 * Never uses innerHTML on captured HTTP/HTML/JS content.
 */
import { inspectCodeChunk } from "./format.js";
import { prettyFormatCode } from "./pretty_core.js";

const SECURITY_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "x-csrf-token",
  "x-xsrf-token",
  "x-auth-token",
  "x-api-key",
  "proxy-authorization",
  "www-authenticate",
  "origin",
  "referer",
  "access-control-allow-origin",
  "access-control-allow-credentials",
  "content-security-policy",
]);

function makeSpan(text, className) {
  if (!className) return document.createTextNode(text);
  const span = document.createElement("span");
  span.className = className;
  span.textContent = text;
  return span;
}

function appendHighlightedText(parent, text, className, offsetState, markRange) {
  const len = text.length;
  const start = offsetState.pos;
  const end = start + len;
  offsetState.pos = end;

  if (!markRange || end <= markRange.start || start >= markRange.end) {
    parent.appendChild(makeSpan(text, className));
    return;
  }

  const relStart = Math.max(0, markRange.start - start);
  const relEnd = Math.min(len, markRange.end - start);

  if (relStart > 0) {
    parent.appendChild(makeSpan(text.slice(0, relStart), className));
  }
  if (relEnd > relStart) {
    const mark = document.createElement("mark");
    mark.className = "jump-highlight";
    mark.appendChild(makeSpan(text.slice(relStart, relEnd), className));
    parent.appendChild(mark);
  }
  if (relEnd < len) {
    parent.appendChild(makeSpan(text.slice(relEnd), className));
  }
}

function renderTokens(parent, tokens, offsetState, markRange, inheritedClass = "") {
  for (const tok of tokens) {
    if (typeof tok === "string") {
      appendHighlightedText(parent, tok, inheritedClass, offsetState, markRange);
    } else if (Array.isArray(tok)) {
      renderTokens(parent, tok, offsetState, markRange, inheritedClass);
    } else if (tok && typeof tok === "object") {
      const alias = Array.isArray(tok.alias)
        ? tok.alias.join(" ")
        : tok.alias || "";
      const cls = [inheritedClass, "token", tok.type, alias].filter(Boolean).join(" ").trim();
      if (typeof tok.content === "string") {
        appendHighlightedText(parent, tok.content, cls, offsetState, markRange);
      } else if (Array.isArray(tok.content)) {
        renderTokens(parent, tok.content, offsetState, markRange, cls);
      } else {
        appendHighlightedText(parent, String(tok.content || ""), cls, offsetState, markRange);
      }
    }
  }
}

export function renderCodeHighlighted(container, text, language = "javascript", markRange = null) {
  container.textContent = "";
  const source = typeof text === "string" ? text : "";
  const { usePrism, wrapMinified } = inspectCodeChunk(source);
  container.classList.toggle("minified-wrap", wrapMinified);
  const frag = document.createDocumentFragment();
  const offsetState = { pos: 0 };

  const Prism = typeof window !== "undefined" ? window.Prism : null;
  const grammar =
    Prism && Prism.languages
      ? Prism.languages[language] || Prism.languages.javascript || Prism.languages.markup
      : null;

  if (usePrism && Prism && grammar && typeof Prism.tokenize === "function") {
    const tokens = Prism.tokenize(source, grammar);
    renderTokens(frag, tokens, offsetState, markRange);
  } else {
    appendHighlightedText(frag, source, "", offsetState, markRange);
  }

  container.appendChild(frag);
  const firstMark = container.querySelector("mark.jump-highlight");
  if (firstMark && typeof firstMark.scrollIntoView === "function") {
    firstMark.scrollIntoView({ block: "center", behavior: "auto" });
  }
}

export function renderCodeLineHighlighted(container, lineText, language = "javascript", markRange = null) {
  container.textContent = "";
  const source = typeof lineText === "string" ? lineText : "";
  if (!source) return;
  const frag = document.createDocumentFragment();
  const offsetState = { pos: 0 };

  const Prism = typeof window !== "undefined" ? window.Prism : null;
  const grammar =
    source.length <= 1800 && Prism && Prism.languages
      ? Prism.languages[language] || Prism.languages.javascript || Prism.languages.markup
      : null;

  if (grammar && typeof Prism.tokenize === "function") {
    const tokens = Prism.tokenize(source, grammar);
    renderTokens(frag, tokens, offsetState, markRange);
  } else {
    appendHighlightedText(frag, source, "", offsetState, markRange);
  }

  container.appendChild(frag);
}

export function detectHttpBodyFormat(bodyText, contentType = "", { pretty = true } = {}) {
  const raw = typeof bodyText === "string" ? bodyText : String(bodyText ?? "");
  const trimmed = raw.trim();
  if (!trimmed) {
    return { kind: "text", formattedText: raw };
  }
  const ct = String(contentType || "").toLowerCase();

  if (
    ct.includes("json") ||
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      return {
        kind: "json",
        formattedText: pretty ? JSON.stringify(parsed, null, 2) : raw,
      };
    } catch {
      // Fall through if invalid JSON
    }
  }

  if (
    ct.includes("x-www-form-urlencoded") ||
    (!trimmed.includes("\n") &&
      !trimmed.startsWith("<") &&
      !trimmed.startsWith("{") &&
      /^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)+$/.test(trimmed))
  ) {
    return {
      kind: "form",
      formattedText: pretty ? trimmed.split("&").join("\n") : raw,
    };
  }

  if (ct.includes("html") || ct.includes("xml") || ct.includes("svg") || trimmed.startsWith("<")) {
    const formattedText =
      pretty && raw.length <= 120000 ? prettyFormatCode(raw, "markup").text : raw;
    return { kind: "markup", formattedText };
  }

  if (ct.includes("css")) {
    const formattedText =
      pretty && raw.length <= 120000 ? prettyFormatCode(raw, "css").text : raw;
    return { kind: "css", formattedText };
  }

  if (ct.includes("javascript") || ct.includes("ecmascript")) {
    const formattedText =
      pretty && raw.length <= 120000 ? prettyFormatCode(raw, "javascript").text : raw;
    return { kind: "javascript", formattedText };
  }

  return { kind: "text", formattedText: raw };
}

function httpStatusTokenClass(code) {
  const n = Number(code);
  if (!Number.isFinite(n)) return "http-ver";
  if (n >= 500) return "http-st-5xx";
  if (n >= 400) return "http-st-4xx";
  if (n >= 300) return "http-st-3xx";
  return "http-st-2xx";
}

function appendUrlWithQueryTokens(frag, rawTarget) {
  const qIdx = rawTarget.indexOf("?");
  if (qIdx === -1) {
    frag.appendChild(makeSpan(rawTarget, "http-url"));
    return;
  }
  const pathPart = rawTarget.slice(0, qIdx);
  const queryPart = rawTarget.slice(qIdx + 1);
  frag.appendChild(makeSpan(pathPart, "http-url"));
  frag.appendChild(makeSpan("?", "token punctuation"));
  const pairs = queryPart.split("&");
  pairs.forEach((pair, idx) => {
    if (idx > 0) frag.appendChild(makeSpan("&", "token punctuation"));
    const eq = pair.indexOf("=");
    if (eq === -1) {
      frag.appendChild(makeSpan(pair, "http-qkey"));
    } else {
      frag.appendChild(makeSpan(pair.slice(0, eq), "http-qkey"));
      frag.appendChild(makeSpan("=", "token punctuation"));
      frag.appendChild(makeSpan(pair.slice(eq + 1), "http-qval"));
    }
  });
}

function appendHttpHeadLines(frag, headText) {
  const lines = headText.replace(/\r\n/g, "\n").split("\n");
  let detectedCt = "";

  lines.forEach((line, idx) => {
    if (idx > 0) frag.appendChild(document.createTextNode("\n"));
    if (idx === 0) {
      const reqMatch = /^([A-Z][A-Z0-9_-]*)\s+(\S+)(\s+HTTP\/[0-9.]+)?$/i.exec(line);
      if (reqMatch) {
        frag.appendChild(makeSpan(reqMatch[1].toUpperCase(), "http-method"));
        frag.appendChild(document.createTextNode(" "));
        appendUrlWithQueryTokens(frag, reqMatch[2]);
        if (reqMatch[3]) {
          frag.appendChild(makeSpan(reqMatch[3], "http-ver"));
        }
        return;
      }
      const statusMatch = /^(HTTP(?:\/[0-9.]+)?)\s+(\d{3}|-)(.*)$/i.exec(line);
      if (statusMatch) {
        frag.appendChild(makeSpan(statusMatch[1], "http-ver"));
        frag.appendChild(document.createTextNode(" "));
        frag.appendChild(makeSpan(statusMatch[2], httpStatusTokenClass(statusMatch[2])));
        if (statusMatch[3]) {
          frag.appendChild(makeSpan(statusMatch[3], "http-ver"));
        }
        return;
      }
    }

    const colonIdx = line.indexOf(":");
    if (colonIdx > 0) {
      const hName = line.slice(0, colonIdx);
      const hRest = line.slice(colonIdx + 1);
      const lowerName = hName.trim().toLowerCase();
      if (lowerName === "content-type" && !detectedCt) {
        detectedCt = hRest.trim();
      }
      const keyCls = SECURITY_HEADERS.has(lowerName)
        ? "http-hkey http-hkey-sec"
        : "http-hkey";
      frag.appendChild(makeSpan(hName, keyCls));
      frag.appendChild(makeSpan(":", "token punctuation"));
      frag.appendChild(makeSpan(hRest, "http-hval"));
      return;
    }

    frag.appendChild(document.createTextNode(line));
  });

  return detectedCt;
}

export function renderHttpRawHighlighted(
  container,
  rawText,
  { prettyBody = true, contentType = "", maxChars = 60000 } = {}
) {
  container.textContent = "";
  const full = typeof rawText === "string" ? rawText : String(rawText ?? "");
  if (!full) return;

  const frag = document.createDocumentFragment();
  const sepMatch = /\r?\n\r?\n/.exec(full);
  const headText = sepMatch ? full.slice(0, sepMatch.index) : full;
  const bodyRaw = sepMatch ? full.slice(sepMatch.index + sepMatch[0].length) : "";

  const headerCt = appendHttpHeadLines(frag, headText);
  const effectiveCt = String(contentType || headerCt || "");

  if (sepMatch) {
    frag.appendChild(document.createTextNode("\n\n"));
  }

  let wrapMinified = false;
  if (bodyRaw) {
    const { kind, formattedText } = detectHttpBodyFormat(bodyRaw, effectiveCt, {
      pretty: Boolean(prettyBody),
    });
    const budget = Math.max(4000, maxChars - headText.length);
    const truncated = formattedText.length > budget;
    const bodyDisplay = truncated ? formattedText.slice(0, budget) : formattedText;
    wrapMinified = !prettyBody && inspectCodeChunk(bodyDisplay).wrapMinified;

    if (kind === "form") {
      const formLines = bodyDisplay.replace(/\r\n/g, "\n").split("\n");
      formLines.forEach((ln, idx) => {
        if (idx > 0) frag.appendChild(document.createTextNode("\n"));
        const eq = ln.indexOf("=");
        if (eq > 0) {
          frag.appendChild(makeSpan(ln.slice(0, eq), "http-qkey"));
          frag.appendChild(makeSpan("=", "token punctuation"));
          frag.appendChild(makeSpan(ln.slice(eq + 1), "http-qval"));
        } else {
          frag.appendChild(document.createTextNode(ln));
        }
      });
    } else {
      const { usePrism } = inspectCodeChunk(bodyDisplay);
      const Prism = typeof window !== "undefined" ? window.Prism : null;
      const grammar =
        kind !== "text" && Prism && Prism.languages ? Prism.languages[kind] : null;
      if (usePrism && Prism && grammar && typeof Prism.tokenize === "function") {
        const tokens = Prism.tokenize(bodyDisplay, grammar);
        renderTokens(frag, tokens, { pos: 0 }, null);
      } else {
        frag.appendChild(document.createTextNode(bodyDisplay));
      }
    }

    if (truncated) {
      frag.appendChild(
        makeSpan(
          "\n\n... (60 KB 초과분 생략 — 복사 버튼으로 전체 원문 복사)",
          "token comment"
        )
      );
    }
  }

  container.classList.toggle("minified-wrap", wrapMinified);
  container.appendChild(frag);
}
