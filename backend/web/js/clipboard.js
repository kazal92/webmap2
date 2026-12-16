/**
 * Clipboard copy helper that works on both secure contexts (`https://`, `localhost`)
 * and non-HTTPS LAN / mobile HTTP contexts via textarea + `execCommand("copy")` fallback.
 */

export async function copyTextToClipboard(text, env = globalThis) {
  const str = String(text ?? "");
  const nav = env?.navigator;
  if (nav?.clipboard && typeof nav.clipboard.writeText === "function") {
    try {
      await nav.clipboard.writeText(str);
      return true;
    } catch {
      // Fall through to legacy textarea copy when Secure Context or permission blocks Clipboard API
    }
  }

  const doc = env?.document;
  if (!doc || typeof doc.createElement !== "function" || !doc.body) {
    throw new Error("클립보드 복사 실패");
  }

  const selection = typeof doc.getSelection === "function" ? doc.getSelection() : null;
  const savedRanges = [];
  if (selection && selection.rangeCount > 0) {
    for (let i = 0; i < selection.rangeCount; i += 1) {
      savedRanges.push(selection.getRangeAt(i));
    }
  }
  const activeEl = doc.activeElement;

  const ta = doc.createElement("textarea");
  ta.value = str;
  ta.setAttribute("readonly", "");
  ta.readOnly = true;
  if (ta.style) {
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    ta.style.fontSize = "16px";
  }

  doc.body.appendChild(ta);
  try {
    if (typeof ta.focus === "function") {
      ta.focus({ preventScroll: true });
    }
    if (typeof ta.select === "function") {
      ta.select();
    }
    if (typeof ta.setSelectionRange === "function") {
      ta.setSelectionRange(0, str.length);
    }
    const ok = typeof doc.execCommand === "function" && Boolean(doc.execCommand("copy"));
    if (!ok) {
      throw new Error("클립보드 복사 실패");
    }
    return true;
  } finally {
    if (ta.parentNode && typeof ta.parentNode.removeChild === "function") {
      ta.parentNode.removeChild(ta);
    } else if (typeof doc.body.removeChild === "function") {
      doc.body.removeChild(ta);
    }
    if (selection && savedRanges.length > 0 && typeof selection.removeAllRanges === "function") {
      try {
        selection.removeAllRanges();
        for (const r of savedRanges) {
          selection.addRange(r);
        }
      } catch {
        // Ignore selection restore issues
      }
    }
    if (activeEl && typeof activeEl.focus === "function") {
      try {
        activeEl.focus({ preventScroll: true });
      } catch {
        // Ignore focus restore issues
      }
    }
  }
}
