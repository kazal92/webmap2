/**
 * Pure O(N) DevTools-style pretty-printer for minified JS, CSS, JSON, and HTML/XML
 * (including inline <script> / <style>) with exact raw-offset remapping.
 * Shared by the background Web Worker, main-thread fallback, and Node unit tests.
 */

const REGEX_PREV_KEYWORDS = new Set([
  "return",
  "case",
  "throw",
  "typeof",
  "void",
  "delete",
  "in",
  "instanceof",
  "of",
  "await",
  "yield",
  "else",
  "do",
]);

const REGEX_PREV_CHARS = new Set([
  "",
  "(",
  "[",
  "{",
  ",",
  ";",
  ":",
  "=",
  "!",
  "?",
  "&",
  "|",
  "~",
  "+",
  "-",
  "*",
  "%",
  "^",
  "<",
  ">",
  "\n",
]);

const HTML_VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

function countLines(text) {
  if (!text) return 0;
  let lines = 1;
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) lines += 1;
  }
  return lines;
}

function createAnchorTracker(anchorOffsets) {
  const list = Array.isArray(anchorOffsets) ? anchorOffsets : [];
  const sorted = list
    .map((raw, idx) => ({ raw: Math.max(0, Number(raw) || 0), idx }))
    .sort((a, b) => a.raw - b.raw);
  const mapped = new Array(list.length).fill(0);
  const checkpoints = [];
  let nextCp = 0;
  let cursor = 0;

  return {
    advanceTo(rawIdx, outLen) {
      while (nextCp <= rawIdx) {
        checkpoints.push(outLen);
        nextCp += 256;
      }
      while (cursor < sorted.length && rawIdx >= sorted[cursor].raw) {
        mapped[sorted[cursor].idx] = outLen;
        cursor += 1;
      }
    },
    finish(outLen) {
      while (cursor < sorted.length) {
        mapped[sorted[cursor].idx] = outLen;
        cursor += 1;
      }
      return { mapped, checkpoints };
    },
  };
}

function createShiftedTracker(parentTracker, rawOffset, outOffset) {
  return {
    advanceTo(localRawIdx, localOutLen) {
      parentTracker.advanceTo(rawOffset + localRawIdx, outOffset + localOutLen);
    },
    finish() {
      return { mapped: [], checkpoints: [] };
    },
  };
}

export function resolvePrettyJumpOffset(rawText, prettyText, rawStart, rawEnd, checkpoints = []) {
  const s = Math.max(0, Number(rawStart) || 0);
  const e = Math.max(s, Number(rawEnd) || s);
  const cpIdx = Math.floor(s / 256);
  const approx =
    Array.isArray(checkpoints) && checkpoints.length > 0
      ? checkpoints[Math.min(checkpoints.length - 1, cpIdx)]
      : Math.floor((s / Math.max(1, rawText.length)) * prettyText.length);
  const snippet = rawText.slice(s, e).trim();
  if (snippet && snippet.length >= 2) {
    const winStart = Math.max(0, approx - 600);
    const hit = prettyText.indexOf(snippet, winStart);
    if (hit !== -1 && hit <= approx + 1600) {
      return { start: hit, end: hit + snippet.length };
    }
    const token = snippet.split(/\s+/)[0];
    if (token && token.length >= 3) {
      const tokHit = prettyText.indexOf(token, winStart);
      if (tokHit !== -1 && tokHit <= approx + 1600) {
        return { start: tokHit, end: tokHit + token.length };
      }
    }
  }
  return { start: approx, end: approx + Math.max(1, Math.min(40, e - s)) };
}

function isMultilineArrayLookahead(raw, openIdx) {
  const n = raw.length;
  const maxScan = Math.min(n, openIdx + 120);
  let depth = 0;
  let quote = "";
  let i = openIdx + 1;
  let itemCount = 0;

  while (i < maxScan) {
    const c = raw[i];
    if (quote) {
      if (c === "\\") {
        i += 2;
        continue;
      }
      if (c === quote) quote = "";
      i += 1;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      quote = c;
      i += 1;
      continue;
    }
    if (c === "[" || c === "{" || c === "(") {
      if (c === "{" || c === "[") return true;
      depth += 1;
    } else if (c === ")" || c === "}") {
      depth = Math.max(0, depth - 1);
    } else if (c === "]") {
      if (depth === 0) {
        return itemCount >= 4 && i - openIdx > 60;
      }
      depth -= 1;
    } else if (c === "," && depth === 0) {
      itemCount += 1;
    }
    i += 1;
  }
  return true;
}

function formatCssWithAnchors(raw, tracker, { baseIndent = 0, returnTextOnly = false } = {}) {
  const n = raw.length;
  const out = [];
  let outLen = 0;
  let indent = baseIndent;
  let atLineStart = true;

  const pushStr = (s) => {
    if (!s) return;
    out.push(s);
    outLen += s.length;
    atLineStart = s.endsWith("\n");
  };

  const ensureIndent = (rawIdx = -1) => {
    if (atLineStart && indent > 0) {
      pushStr("  ".repeat(indent));
    }
    if (rawIdx >= 0) tracker.advanceTo(rawIdx, outLen);
  };

  const emitNewline = () => {
    if (!atLineStart) pushStr("\n");
  };

  const skipSpaces = (idx) => {
    let k = idx;
    while (k < n && (raw[k] === " " || raw[k] === "\t" || raw[k] === "\r" || raw[k] === "\n")) {
      k += 1;
    }
    return k;
  };

  let i = 0;
  while (i < n) {
    const ch = raw[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      tracker.advanceTo(i, outLen);
      const nextIdx = skipSpaces(i + 1);
      const nextCh = raw[nextIdx] || "";
      if (!atLineStart && nextIdx < n && !"{};:,)".includes(nextCh)) {
        const prev = out[out.length - 1] || "";
        if (!prev.endsWith(" ") && !prev.endsWith("(")) pushStr(" ");
      }
      i = nextIdx;
      continue;
    }

    if (ch === "/" && raw[i + 1] === "*") {
      ensureIndent(i);
      pushStr("/*");
      i += 2;
      while (i < n) {
        tracker.advanceTo(i, outLen);
        if (raw[i] === "*" && raw[i + 1] === "/") {
          pushStr("*/");
          i += 2;
          break;
        }
        if (raw[i] !== "\r") pushStr(raw[i]);
        i += 1;
      }
      emitNewline();
      continue;
    }

    if (ch === '"' || ch === "'") {
      const q = ch;
      ensureIndent(i);
      pushStr(q);
      i += 1;
      while (i < n) {
        tracker.advanceTo(i, outLen);
        const c = raw[i];
        if (c === "\\") {
          pushStr(c);
          i += 1;
          if (i < n) {
            tracker.advanceTo(i, outLen);
            pushStr(raw[i]);
            i += 1;
          }
          continue;
        }
        pushStr(c);
        i += 1;
        if (c === q) break;
      }
      continue;
    }

    if (ch === "{") {
      ensureIndent(i);
      const prev = out[out.length - 1] || "";
      if (!atLineStart && prev && !prev.endsWith(" ")) pushStr(" ");
      pushStr("{");
      indent += 1;
      emitNewline();
      i = skipSpaces(i + 1);
      continue;
    }

    if (ch === "}") {
      indent = Math.max(baseIndent, indent - 1);
      emitNewline();
      ensureIndent(i);
      pushStr("}");
      emitNewline();
      i = skipSpaces(i + 1);
      continue;
    }

    if (ch === ";") {
      ensureIndent(i);
      pushStr(";");
      emitNewline();
      i = skipSpaces(i + 1);
      continue;
    }

    if (ch === "," && indent === baseIndent) {
      ensureIndent(i);
      pushStr(", ");
      i = skipSpaces(i + 1);
      continue;
    }

    if (ch === ":" && indent > baseIndent) {
      ensureIndent(i);
      pushStr(": ");
      i = skipSpaces(i + 1);
      continue;
    }

    ensureIndent(i);
    pushStr(ch);
    i += 1;
  }

  const text = out.join("").trimEnd();
  if (returnTextOnly) return text;
  const fin = tracker.finish(text.length);
  return {
    text,
    formatted: true,
    mappedOffsets: fin.mapped,
    checkpoints: fin.checkpoints,
    lineCount: countLines(text),
  };
}

function formatJsWithAnchors(raw, tracker, { baseIndent = 0, returnTextOnly = false } = {}) {
  const n = raw.length;
  const out = [];
  let outLen = 0;
  let indent = baseIndent;
  const ctxStack = []; // "for_paren" | "paren" | "brace" | "array_ml" | "array_inline"
  let atLineStart = true;
  let lastTokenKind = "start"; // "start" | "punct" | "word" | "other"
  let lastWord = "";
  let lastPunct = "";

  const pushStr = (s) => {
    if (!s) return;
    out.push(s);
    outLen += s.length;
    atLineStart = s.endsWith("\n");
  };

  const ensureIndent = (rawIdx = -1) => {
    if (atLineStart && indent > 0) {
      pushStr("  ".repeat(indent));
    }
    if (rawIdx >= 0) {
      tracker.advanceTo(rawIdx, outLen);
    }
  };

  const emitNewline = () => {
    if (!atLineStart) {
      pushStr("\n");
    }
  };

  const skipSpacesAndReturns = (idx) => {
    let k = idx;
    while (k < n && (raw[k] === " " || raw[k] === "\t" || raw[k] === "\r")) {
      k += 1;
    }
    return k;
  };

  const skipAllWhitespace = (idx) => {
    let k = idx;
    while (
      k < n &&
      (raw[k] === " " || raw[k] === "\t" || raw[k] === "\r" || raw[k] === "\n")
    ) {
      k += 1;
    }
    return k;
  };

  const canStartRegex = () => {
    if (lastTokenKind === "start") return true;
    if (lastTokenKind === "word") return REGEX_PREV_KEYWORDS.has(lastWord);
    if (lastTokenKind === "punct") return REGEX_PREV_CHARS.has(lastPunct);
    return false;
  };

  const topCtx = () => (ctxStack.length > 0 ? ctxStack[ctxStack.length - 1] : "");

  let i = 0;
  while (i < n) {
    const ch = raw[i];

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      tracker.advanceTo(i, outLen);
      if (ch === "\n") {
        if (!atLineStart) emitNewline();
        i += 1;
        continue;
      }
      if (!atLineStart) {
        const nextIdx = skipSpacesAndReturns(i + 1);
        const nextCh = raw[nextIdx] || "";
        const prev = out[out.length - 1] || "";
        if (
          nextIdx < n &&
          nextCh !== "\n" &&
          nextCh !== ";" &&
          nextCh !== "," &&
          nextCh !== ")" &&
          nextCh !== "]" &&
          nextCh !== "}" &&
          !prev.endsWith(" ")
        ) {
          pushStr(" ");
        }
        for (let k = i + 1; k < nextIdx; k += 1) tracker.advanceTo(k, outLen);
        i = nextIdx;
      } else {
        i += 1;
      }
      continue;
    }

    // Line comment
    if (ch === "/" && raw[i + 1] === "/") {
      ensureIndent(i);
      while (i < n && raw[i] !== "\n") {
        tracker.advanceTo(i, outLen);
        if (raw[i] !== "\r") pushStr(raw[i]);
        i += 1;
      }
      if (i < n && raw[i] === "\n") {
        tracker.advanceTo(i, outLen);
        emitNewline();
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && raw[i + 1] === "*") {
      ensureIndent(i);
      pushStr("/*");
      tracker.advanceTo(i + 1, outLen - 1);
      i += 2;
      while (i < n) {
        tracker.advanceTo(i, outLen);
        if (raw[i] === "*" && raw[i + 1] === "/") {
          pushStr("*/");
          tracker.advanceTo(i + 1, outLen - 1);
          i += 2;
          break;
        }
        if (raw[i] !== "\r") pushStr(raw[i]);
        i += 1;
      }
      continue;
    }

    // String literals & template literals
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      ensureIndent(i);
      pushStr(quote);
      i += 1;
      while (i < n) {
        tracker.advanceTo(i, outLen);
        const c = raw[i];
        if (c === "\\") {
          pushStr(c);
          i += 1;
          if (i < n) {
            tracker.advanceTo(i, outLen);
            pushStr(raw[i]);
            i += 1;
          }
          continue;
        }
        pushStr(c);
        i += 1;
        if (c === quote) break;
      }
      lastTokenKind = "other";
      lastWord = "";
      lastPunct = "";
      continue;
    }

    // Regex literal
    if (ch === "/" && canStartRegex()) {
      ensureIndent(i);
      pushStr("/");
      i += 1;
      let inClass = false;
      while (i < n) {
        tracker.advanceTo(i, outLen);
        const c = raw[i];
        if (c === "\n" || c === "\r") {
          break;
        }
        if (c === "\\") {
          pushStr(c);
          i += 1;
          if (i < n) {
            tracker.advanceTo(i, outLen);
            pushStr(raw[i]);
            i += 1;
          }
          continue;
        }
        if (c === "[") inClass = true;
        else if (c === "]") inClass = false;
        pushStr(c);
        i += 1;
        if (c === "/" && !inClass) break;
      }
      while (i < n && /[a-zA-Z]/.test(raw[i])) {
        tracker.advanceTo(i, outLen);
        pushStr(raw[i]);
        i += 1;
      }
      lastTokenKind = "other";
      lastWord = "";
      lastPunct = "";
      continue;
    }

    // Identifier / keyword tracking
    if (/[A-Za-z_$]/.test(ch)) {
      ensureIndent(i);
      const start = i;
      while (i < n && /[A-Za-z0-9_$]/.test(raw[i])) {
        tracker.advanceTo(i, outLen);
        pushStr(raw[i]);
        i += 1;
      }
      lastTokenKind = "word";
      lastWord = raw.slice(start, i);
      lastPunct = "";
      continue;
    }

    if (/[0-9]/.test(ch)) {
      ensureIndent(i);
      while (i < n && /[0-9A-Za-z_.]/.test(raw[i])) {
        tracker.advanceTo(i, outLen);
        pushStr(raw[i]);
        i += 1;
      }
      lastTokenKind = "other";
      lastWord = "";
      lastPunct = "";
      continue;
    }

    // Parentheses
    if (ch === "(") {
      ensureIndent(i);
      pushStr("(");
      ctxStack.push(lastTokenKind === "word" && lastWord === "for" ? "for_paren" : "paren");
      i += 1;
      lastTokenKind = "punct";
      lastPunct = "(";
      lastWord = "";
      continue;
    }
    if (ch === ")") {
      ensureIndent(i);
      pushStr(")");
      if (topCtx() === "for_paren" || topCtx() === "paren") {
        ctxStack.pop();
      }
      i += 1;
      lastTokenKind = "punct";
      lastPunct = ")";
      lastWord = "";
      continue;
    }

    // Brackets (arrays vs member indexing)
    if (ch === "[") {
      const look = skipAllWhitespace(i + 1);
      if (look < n && raw[look] === "]") {
        ensureIndent(i);
        pushStr("[]");
        for (let k = i + 1; k <= look; k += 1) tracker.advanceTo(k, outLen);
        i = look + 1;
        lastTokenKind = "other";
        lastPunct = "]";
        lastWord = "";
        continue;
      }
      const isMl = isMultilineArrayLookahead(raw, i);
      ensureIndent(i);
      pushStr("[");
      if (isMl) {
        ctxStack.push("array_ml");
        indent += 1;
        emitNewline();
        i = skipAllWhitespace(i + 1);
      } else {
        ctxStack.push("array_inline");
        i += 1;
      }
      lastTokenKind = "punct";
      lastPunct = "[";
      lastWord = "";
      continue;
    }

    if (ch === "]") {
      if (topCtx() === "array_ml") {
        ctxStack.pop();
        indent = Math.max(baseIndent, indent - 1);
        emitNewline();
        ensureIndent(i);
        pushStr("]");
      } else {
        if (topCtx() === "array_inline") ctxStack.pop();
        ensureIndent(i);
        pushStr("]");
      }
      i += 1;
      lastTokenKind = "punct";
      lastPunct = "]";
      lastWord = "";
      continue;
    }

    // Braces
    if (ch === "{") {
      const look = skipAllWhitespace(i + 1);
      if (look < n && raw[look] === "}") {
        ensureIndent(i);
        pushStr("{}");
        for (let k = i + 1; k <= look; k += 1) tracker.advanceTo(k, outLen);
        i = look + 1;
        lastTokenKind = "other";
        lastPunct = "}";
        lastWord = "";
        continue;
      }
      ensureIndent(i);
      if (lastTokenKind === "word" && /^(?:else|try|finally|do)$/.test(lastWord)) {
        const prev = out[out.length - 1] || "";
        if (!atLineStart && prev && !prev.endsWith(" ")) pushStr(" ");
      }
      pushStr("{");
      ctxStack.push("brace");
      indent += 1;
      emitNewline();
      i += 1;
      while (i < n && (raw[i] === " " || raw[i] === "\t" || raw[i] === "\r" || raw[i] === "\n")) {
        tracker.advanceTo(i, outLen);
        i += 1;
      }
      lastTokenKind = "punct";
      lastPunct = "{";
      lastWord = "";
      continue;
    }

    if (ch === "}") {
      if (topCtx() === "brace") ctxStack.pop();
      indent = Math.max(baseIndent, indent - 1);
      emitNewline();
      ensureIndent(i);
      pushStr("}");
      i += 1;
      const look = skipAllWhitespace(i);
      const nextCh = raw[look] || "";
      const restWord = raw.slice(look, look + 8);
      if (/^(?:else|catch|finally)\b/.test(restWord)) {
        pushStr(" ");
        for (let k = i; k < look; k += 1) tracker.advanceTo(k, outLen);
        i = look;
      } else if (nextCh && !"),;].".includes(nextCh)) {
        emitNewline();
        for (let k = i; k < look; k += 1) tracker.advanceTo(k, outLen);
        i = look;
      }
      lastTokenKind = "punct";
      lastPunct = "}";
      lastWord = "";
      continue;
    }

    // Semicolons: break lines everywhere except inside `for (...)` header
    if (ch === ";") {
      ensureIndent(i);
      pushStr(";");
      i += 1;
      if (topCtx() !== "for_paren") {
        while (i < n && (raw[i] === " " || raw[i] === "\t" || raw[i] === "\r" || raw[i] === "\n")) {
          tracker.advanceTo(i, outLen);
          i += 1;
        }
        if (i < n) emitNewline();
      }
      lastTokenKind = "punct";
      lastPunct = ";";
      lastWord = "";
      continue;
    }

    // Commas: break lines inside objects / multiline arrays (even inside call arguments!), keep ", " inline otherwise
    if (ch === ",") {
      ensureIndent(i);
      pushStr(",");
      i += 1;
      const cur = topCtx();
      const look = skipAllWhitespace(i);
      if ((cur === "brace" || cur === "array_ml") && indent > baseIndent) {
        if (look < n && raw[look] !== "}" && raw[look] !== "]") {
          emitNewline();
          for (let k = i; k < look; k += 1) tracker.advanceTo(k, outLen);
          i = look;
        }
      } else if (look < n && raw[look] !== ")" && raw[look] !== "]") {
        pushStr(" ");
        for (let k = i; k < look; k += 1) tracker.advanceTo(k, outLen);
        i = look;
      }
      lastTokenKind = "punct";
      lastPunct = ",";
      lastWord = "";
      continue;
    }

    ensureIndent(i);
    pushStr(ch);
    lastTokenKind = "punct";
    lastPunct = ch;
    lastWord = "";
    i += 1;
  }

  const text = out.join("").trimEnd();
  if (returnTextOnly) return text;
  const fin = tracker.finish(text.length);
  return {
    text,
    formatted: true,
    mappedOffsets: fin.mapped,
    checkpoints: fin.checkpoints,
    lineCount: countLines(text),
  };
}

function formatMarkupWithAnchors(raw, tracker) {
  const n = raw.length;
  const out = [];
  let outLen = 0;
  let indent = 0;
  let atLineStart = true;

  const pushStr = (s) => {
    if (!s) return;
    out.push(s);
    outLen += s.length;
    atLineStart = s.endsWith("\n");
  };

  const newlineIndent = (lvl) => {
    if (!atLineStart) {
      pushStr("\n");
    }
    if (lvl > 0) {
      pushStr("  ".repeat(lvl));
    }
  };

  let i = 0;
  while (i < n) {
    tracker.advanceTo(i, outLen);
    const ch = raw[i];

    if (ch === "<") {
      if (raw.startsWith("<!--", i)) {
        const end = raw.indexOf("-->", i + 4);
        const stop = end === -1 ? n : end + 3;
        newlineIndent(indent);
        for (let k = i; k < stop; k += 1) {
          tracker.advanceTo(k, outLen);
          pushStr(raw[k]);
        }
        i = stop;
        continue;
      }
      if (raw[i + 1] === "!" || raw[i + 1] === "?") {
        const gt = raw.indexOf(">", i + 1);
        const stop = gt === -1 ? n : gt + 1;
        newlineIndent(indent);
        for (let k = i; k < stop; k += 1) {
          tracker.advanceTo(k, outLen);
          pushStr(raw[k]);
        }
        i = stop;
        continue;
      }

      let j = i + 1;
      let attrQuote = "";
      while (j < n) {
        const c = raw[j];
        if (attrQuote) {
          if (c === attrQuote) attrQuote = "";
        } else if (c === '"' || c === "'") {
          attrQuote = c;
        } else if (c === ">") {
          j += 1;
          break;
        }
        j += 1;
      }
      const tagText = raw.slice(i, j);
      const isClose = /^<\s*\//.test(tagText);
      const isSelfClose = /\/\s*>$/.test(tagText);
      const nameMatch = tagText.match(/^<\s*\/?\s*([A-Za-z0-9:_-]+)/);
      const tagName = nameMatch ? nameMatch[1].toLowerCase() : "";

      if (isClose) {
        indent = Math.max(0, indent - 1);
      }
      if (outLen > 0) {
        newlineIndent(indent);
      } else if (indent > 0) {
        pushStr("  ".repeat(indent));
      }

      for (let k = i; k < j; k += 1) {
        tracker.advanceTo(k, outLen);
        pushStr(raw[k]);
      }

      if (!isClose && !isSelfClose && (tagName === "script" || tagName === "style")) {
        const closeRe = tagName === "script" ? /<\/script\s*>/i : /<\/style\s*>/i;
        const restSlice = raw.slice(j);
        const closeMatch = closeRe.exec(restSlice);
        if (closeMatch) {
          const innerStart = j;
          const innerEnd = j + closeMatch.index;
          const closeEnd = innerEnd + closeMatch[0].length;
          const innerRaw = raw.slice(innerStart, innerEnd);
          const innerTrimmed = innerRaw.trim();
          if (innerTrimmed) {
            const innerIndent = indent + 1;
            let formattedInner = "";
            const isJsonScript =
              tagName === "script" && /type\s*=\s*["']application\/(?:ld\+)?json["']/i.test(tagText);
            if (isJsonScript) {
              try {
                const prettyJson = JSON.stringify(JSON.parse(innerTrimmed), null, 2);
                formattedInner = prettyJson
                  .split("\n")
                  .map((ln) => `${"  ".repeat(innerIndent)}${ln}`)
                  .join("\n");
              } catch {
                // fallback below
              }
            }
            if (!formattedInner) {
              pushStr("\n");
              const subTracker = createShiftedTracker(tracker, innerStart, outLen);
              const trimmedLead = innerRaw.length - innerRaw.trimStart().length;
              const shiftedSub =
                trimmedLead > 0
                  ? createShiftedTracker(tracker, innerStart + trimmedLead, outLen)
                  : subTracker;
              formattedInner =
                tagName === "style"
                  ? formatCssWithAnchors(innerRaw.trim(), shiftedSub, {
                      baseIndent: innerIndent,
                      returnTextOnly: true,
                    })
                  : formatJsWithAnchors(innerRaw.trim(), shiftedSub, {
                      baseIndent: innerIndent,
                      returnTextOnly: true,
                    });
              pushStr(formattedInner);
            } else {
              pushStr("\n");
              pushStr(formattedInner);
            }
            newlineIndent(indent);
          }
          for (let k = innerEnd; k < closeEnd; k += 1) {
            tracker.advanceTo(k, outLen);
            pushStr(raw[k]);
          }
          i = closeEnd;
          continue;
        }
      }

      if (!isClose && !isSelfClose && tagName && !HTML_VOID_TAGS.has(tagName)) {
        indent += 1;
      }
      i = j;
      continue;
    }

    if (ch === "\r" || ch === "\n" || ch === " " || ch === "\t") {
      let wsEnd = i + 1;
      while (wsEnd < n && (raw[wsEnd] === " " || raw[wsEnd] === "\t" || raw[wsEnd] === "\r" || raw[wsEnd] === "\n")) {
        wsEnd += 1;
      }
      const prevWasTag = outLen > 0 && raw[i - 1] === ">";
      const nextIsTag = wsEnd < n && raw[wsEnd] === "<";
      if ((prevWasTag && nextIsTag) || atLineStart) {
        for (let k = i; k < wsEnd; k += 1) tracker.advanceTo(k, outLen);
        i = wsEnd;
        continue;
      }
      pushStr(raw[wsEnd - 1] === "\n" || ch === "\n" ? "\n" : " ");
      for (let k = i + 1; k < wsEnd; k += 1) tracker.advanceTo(k, outLen);
      i = wsEnd;
      continue;
    }

    if (atLineStart && indent > 0) {
      pushStr("  ".repeat(indent));
    }
    pushStr(ch);
    i += 1;
  }

  const text = out.join("").trimEnd();
  const fin = tracker.finish(text.length);
  return {
    text,
    formatted: true,
    mappedOffsets: fin.mapped,
    checkpoints: fin.checkpoints,
    lineCount: countLines(text),
  };
}

export function prettyFormatCode(rawText, lang = "javascript", { anchorOffsets = [] } = {}) {
  const raw = typeof rawText === "string" ? rawText : "";
  const tracker = createAnchorTracker(anchorOffsets);
  if (!raw) {
    const fin = tracker.finish(0);
    return {
      text: "",
      formatted: false,
      mappedOffsets: fin.mapped,
      checkpoints: fin.checkpoints,
      lineCount: 0,
    };
  }

  const lowerLang = String(lang || "javascript").toLowerCase();
  if (lowerLang === "json" && (!anchorOffsets || anchorOffsets.length === 0)) {
    try {
      const parsed = JSON.parse(raw);
      const formattedJson = JSON.stringify(parsed, null, 2);
      return {
        text: formattedJson,
        formatted: true,
        mappedOffsets: [],
        checkpoints: [],
        lineCount: countLines(formattedJson),
      };
    } catch {
      // fall through to JS/JSON scanner
    }
  }

  if (lowerLang === "markup" || lowerLang === "html" || lowerLang === "xml") {
    return formatMarkupWithAnchors(raw, tracker);
  }
  if (lowerLang === "css") {
    return formatCssWithAnchors(raw, tracker);
  }

  return formatJsWithAnchors(raw, tracker);
}
