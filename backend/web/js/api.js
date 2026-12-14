/**
 * API client with mandatory `x-webmap-action` CSRF header for state mutations.
 */

export async function apiJson(url, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.headers || {}) };

  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    headers["x-webmap-action"] = options.action || "sync";
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
  }

  const resp = await fetch(url, {
    ...options,
    method,
    headers,
  });

  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errData = await resp.json();
      if (errData && errData.detail) detail = errData.detail;
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }
  return resp.json();
}
