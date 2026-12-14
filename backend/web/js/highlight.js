/**
 * Safe DOM-only PrismJS syntax highlighter with <mark> offset range injection.
 * Never uses innerHTML on captured HTML/JS content.
 */
import { inspectCodeChunk } from "./format.js";

function appendHighlightedText(parent, text, className, offsetState, markRange) {
  const len = text.length;
  const start = offsetState.pos;
  const end = start + len;
  offsetState.pos = end;

  const makeSpan = (slice) => {
    if (!className) return document.createTextNode(slice);
    const span = document.createElement("span");
    span.className = className;
    span.textContent = slice;
    return span;
  };

  if (!markRange || end <= markRange.start || start >= markRange.end) {
    parent.appendChild(makeSpan(text));
    return;
  }

  const relStart = Math.max(0, markRange.start - start);
  const relEnd = Math.min(len, markRange.end - start);

  if (relStart > 0) {
    parent.appendChild(makeSpan(text.slice(0, relStart)));
  }
  if (relEnd > relStart) {
    const mark = document.createElement("mark");
    mark.className = "jump-highlight";
    mark.appendChild(makeSpan(text.slice(relStart, relEnd)));
    parent.appendChild(mark);
  }
  if (relEnd < len) {
    parent.appendChild(makeSpan(text.slice(relEnd)));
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
