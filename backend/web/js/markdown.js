/**
 * Safe DOM-based Markdown renderer (zero innerHTML / XSS-safe links).
 */

export function isSafeMarkdownLinkUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return false;
  if (s.startsWith("#") || s.startsWith("/")) return !s.startsWith("//");
  try {
    const parsed = new URL(s);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function parseInlineTokens(text) {
  const src = String(text ?? "");
  if (!src) return [];
  const tokens = [];
  const pattern = /(`[^`\n]+`|\*\*[^*\n]+\*\*|__[^_\n]+__|\[[^\]\n]+\]\([^)\s\n]+\)|\*[^*\n]+\*)/g;
  let lastIndex = 0;
  let match;

  while ((match = pattern.exec(src)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ type: "text", text: src.slice(lastIndex, match.index) });
    }
    const raw = match[0];
    if (raw.startsWith("`") && raw.endsWith("`")) {
      tokens.push({ type: "code", text: raw.slice(1, -1) });
    } else if (
      (raw.startsWith("**") && raw.endsWith("**")) ||
      (raw.startsWith("__") && raw.endsWith("__"))
    ) {
      tokens.push({ type: "strong", text: raw.slice(2, -2) });
    } else if (raw.startsWith("[")) {
      const sep = raw.indexOf("](");
      const label = sep > 0 ? raw.slice(1, sep) : raw;
      const href = sep > 0 ? raw.slice(sep + 2, -1) : "";
      if (isSafeMarkdownLinkUrl(href)) {
        tokens.push({ type: "link", text: label, href });
      } else {
        tokens.push({ type: "text", text: raw });
      }
    } else if (raw.startsWith("*") && raw.endsWith("*")) {
      tokens.push({ type: "em", text: raw.slice(1, -1) });
    } else {
      tokens.push({ type: "text", text: raw });
    }
    lastIndex = pattern.lastIndex;
  }

  if (lastIndex < src.length) {
    tokens.push({ type: "text", text: src.slice(lastIndex) });
  }
  return tokens;
}

function splitTableRow(line) {
  let trimmed = String(line || "").trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  const cells = [];
  let cur = "";
  let escaped = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "|") {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparatorLine(line) {
  const s = String(line || "").trim();
  if (!s.includes("|") && !s.includes("-")) return false;
  const cells = splitTableRow(s);
  if (cells.length === 0) return false;
  return cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function parseTableAlignments(line) {
  return splitTableRow(line).map((c) => {
    if (c.startsWith(":") && c.endsWith(":")) return "center";
    if (c.endsWith(":")) return "right";
    if (c.startsWith(":")) return "left";
    return "";
  });
}

function isFenceStart(line) {
  const m = String(line || "").match(/^\s{0,3}(`{3,}|~{3,})(.*)$/);
  if (!m) return null;
  return { marker: m[1][0], minLen: m[1].length, lang: m[2].trim() };
}

function isHeadingLine(line) {
  return /^\s{0,3}(#{1,6})\s+(.*)$/.exec(line);
}

function isHrLine(line) {
  return /^\s{0,3}(?:-\s*){3,}$|^\s{0,3}(?:\*\s*){3,}$|^\s{0,3}(?:_\s*){3,}$/.test(line);
}

function isListLine(line) {
  const ul = /^\s*[-*+]\s+(.*)$/.exec(line);
  if (ul) return { ordered: false, text: ul[1] };
  const ol = /^\s*\d+\.\s+(.*)$/.exec(line);
  if (ol) return { ordered: true, text: ol[1] };
  return null;
}

export function parseMarkdownBlocks(mdText) {
  const normalized = String(mdText ?? "").replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const blocks = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }

    const fence = isFenceStart(line);
    if (fence) {
      i += 1;
      const codeLines = [];
      const closeRe = new RegExp(`^\\s{0,3}${fence.marker}{${fence.minLen},}\\s*$`);
      while (i < lines.length && !closeRe.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ type: "code", lang: fence.lang, text: codeLines.join("\n") });
      continue;
    }

    const heading = isHeadingLine(line);
    if (heading) {
      blocks.push({
        type: "heading",
        level: Math.min(6, Math.max(1, heading[1].length)),
        text: heading[2].trim(),
      });
      i += 1;
      continue;
    }

    if (isHrLine(line)) {
      blocks.push({ type: "hr" });
      i += 1;
      continue;
    }

    if (/^\s{0,3}>\s?/.test(line)) {
      const quoteLines = [];
      while (i < lines.length && /^\s{0,3}>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^\s{0,3}>\s?/, ""));
        i += 1;
      }
      blocks.push({ type: "blockquote", text: quoteLines.join("\n") });
      continue;
    }

    if (
      i + 1 < lines.length &&
      line.includes("|") &&
      isTableSeparatorLine(lines[i + 1])
    ) {
      const headers = splitTableRow(line);
      const alignments = parseTableAlignments(lines[i + 1]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      blocks.push({ type: "table", headers, alignments, rows });
      continue;
    }

    const listStart = isListLine(line);
    if (listStart) {
      const ordered = listStart.ordered;
      const items = [];
      while (i < lines.length) {
        const cur = isListLine(lines[i]);
        if (!cur || cur.ordered !== ordered) break;
        items.push(cur.text);
        i += 1;
      }
      blocks.push({ type: "list", ordered, items });
      continue;
    }

    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !isFenceStart(lines[i]) &&
      !isHeadingLine(lines[i]) &&
      !isHrLine(lines[i]) &&
      !/^\s{0,3}>\s?/.test(lines[i]) &&
      !isListLine(lines[i]) &&
      !(i + 1 < lines.length && lines[i].includes("|") && isTableSeparatorLine(lines[i + 1]))
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: "paragraph", text: paraLines.join(" ") });
    } else {
      i += 1;
    }
  }

  return blocks;
}

function appendInlineContent(parent, text, doc) {
  for (const tok of parseInlineTokens(text)) {
    if (tok.type === "code") {
      const el = doc.createElement("code");
      el.className = "md-inline-code";
      el.textContent = tok.text;
      parent.appendChild(el);
    } else if (tok.type === "strong") {
      const el = doc.createElement("strong");
      el.textContent = tok.text;
      parent.appendChild(el);
    } else if (tok.type === "em") {
      const el = doc.createElement("em");
      el.textContent = tok.text;
      parent.appendChild(el);
    } else if (tok.type === "link") {
      const a = doc.createElement("a");
      a.href = tok.href;
      a.textContent = tok.text;
      if (tok.href.startsWith("http:") || tok.href.startsWith("https:")) {
        a.target = "_blank";
        a.rel = "noopener noreferrer";
      }
      parent.appendChild(a);
    } else {
      parent.appendChild(doc.createTextNode(tok.text));
    }
  }
}

export function renderMarkdownToElement(mdText, doc = document) {
  const root = doc.createElement("div");
  root.className = "md-preview";
  const blocks = parseMarkdownBlocks(mdText);

  for (const blk of blocks) {
    if (blk.type === "heading") {
      const h = doc.createElement(`h${blk.level}`);
      h.className = `md-h md-h${blk.level}`;
      appendInlineContent(h, blk.text, doc);
      root.appendChild(h);
    } else if (blk.type === "hr") {
      const hr = doc.createElement("hr");
      hr.className = "md-hr";
      root.appendChild(hr);
    } else if (blk.type === "blockquote") {
      const bq = doc.createElement("blockquote");
      bq.className = "md-quote";
      appendInlineContent(bq, blk.text, doc);
      root.appendChild(bq);
    } else if (blk.type === "code") {
      const wrap = doc.createElement("div");
      wrap.className = "md-code-wrap";
      if (blk.lang) {
        const langLbl = doc.createElement("div");
        langLbl.className = "md-code-lang";
        langLbl.textContent = blk.lang;
        wrap.appendChild(langLbl);
      }
      const pre = doc.createElement("pre");
      pre.className = "code-box md-code-block";
      pre.textContent = blk.text;
      wrap.appendChild(pre);
      root.appendChild(wrap);
    } else if (blk.type === "list") {
      const listEl = doc.createElement(blk.ordered ? "ol" : "ul");
      listEl.className = "md-list";
      for (const item of blk.items) {
        const li = doc.createElement("li");
        appendInlineContent(li, item, doc);
        listEl.appendChild(li);
      }
      root.appendChild(listEl);
    } else if (blk.type === "table") {
      const wrap = doc.createElement("div");
      wrap.className = "md-table-wrap";
      const table = doc.createElement("table");
      table.className = "md-table";

      const thead = doc.createElement("thead");
      const htr = doc.createElement("tr");
      blk.headers.forEach((hText, idx) => {
        const th = doc.createElement("th");
        if (blk.alignments[idx]) th.style.textAlign = blk.alignments[idx];
        appendInlineContent(th, hText, doc);
        htr.appendChild(th);
      });
      thead.appendChild(htr);
      table.appendChild(thead);

      const tbody = doc.createElement("tbody");
      for (const row of blk.rows) {
        const tr = doc.createElement("tr");
        for (let idx = 0; idx < blk.headers.length; idx += 1) {
          const td = doc.createElement("td");
          if (blk.alignments[idx]) td.style.textAlign = blk.alignments[idx];
          appendInlineContent(td, row[idx] ?? "", doc);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
      root.appendChild(wrap);
    } else if (blk.type === "paragraph") {
      const p = doc.createElement("p");
      p.className = "md-p";
      appendInlineContent(p, blk.text, doc);
      root.appendChild(p);
    }
  }

  return root;
}
