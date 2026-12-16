import { prettyFormatCode } from "./pretty_core.js";

self.onmessage = (ev) => {
  const data = ev?.data || {};
  const { reqId, rawText, lang = "javascript", anchorOffsets = [] } = data;
  const started = typeof performance !== "undefined" ? performance.now() : Date.now();
  try {
    const res = prettyFormatCode(rawText || "", lang, { anchorOffsets });
    const ended = typeof performance !== "undefined" ? performance.now() : Date.now();
    self.postMessage({
      reqId,
      ok: true,
      text: res.text,
      formatted: res.formatted,
      mappedOffsets: res.mappedOffsets,
      checkpoints: res.checkpoints || [],
      lineCount: res.lineCount,
      elapsedMs: Math.round(ended - started),
    });
  } catch (err) {
    self.postMessage({
      reqId,
      ok: false,
      error: err?.message || String(err),
    });
  }
};
