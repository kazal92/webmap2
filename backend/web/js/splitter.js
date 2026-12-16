/**
 * Reusable horizontal panel splitter using Pointer Events + CSS custom properties + localStorage.
 */

export function clampSplitterWidth(
  rawWidth,
  {
    defaultWidth = 320,
    minWidth = 220,
    maxWidth = 680,
    containerWidth = 0,
    reserveRight = 260,
  } = {}
) {
  const numeric = Number(rawWidth);
  const base = Number.isFinite(numeric) && numeric > 0 ? numeric : defaultWidth;
  let upper = Math.max(minWidth, maxWidth);
  if (Number.isFinite(containerWidth) && containerWidth > 0) {
    const spaceUpper = Math.max(minWidth, Math.floor(containerWidth - reserveRight));
    upper = Math.min(upper, spaceUpper);
  }
  return Math.round(Math.max(minWidth, Math.min(upper, base)));
}

export function attachHorizontalSplitter({
  container,
  splitter,
  cssVar = "--split-left-width",
  storageKey = "",
  defaultWidth = 320,
  minWidth = 220,
  maxWidth = 680,
  reserveRight = 260,
  onResize = null,
} = {}) {
  if (!container || !splitter) return null;

  let currentWidth = defaultWidth;
  if (storageKey) {
    try {
      const saved = Number(localStorage.getItem(storageKey));
      if (Number.isFinite(saved) && saved > 0) {
        currentWidth = clampSplitterWidth(saved, {
          defaultWidth,
          minWidth,
          maxWidth,
        });
      }
    } catch {
      // ignore storage errors
    }
  } else {
    currentWidth = clampSplitterWidth(defaultWidth, {
      defaultWidth,
      minWidth,
      maxWidth,
    });
  }

  const applyWidth = (nextWidth, { persist = false } = {}) => {
    const cw = container.getBoundingClientRect().width;
    const clamped = clampSplitterWidth(nextWidth, {
      defaultWidth,
      minWidth,
      maxWidth,
      containerWidth: cw,
      reserveRight,
    });
    currentWidth = clamped;
    container.style.setProperty(cssVar, `${clamped}px`);
    if (persist && storageKey) {
      try {
        localStorage.setItem(storageKey, String(clamped));
      } catch {
        // ignore storage errors
      }
    }
    if (typeof onResize === "function") {
      onResize(clamped);
    }
    return clamped;
  };

  container.style.setProperty(cssVar, `${currentWidth}px`);

  splitter.setAttribute("role", "separator");
  splitter.setAttribute("aria-orientation", "vertical");
  if (!splitter.hasAttribute("tabindex")) {
    splitter.tabIndex = 0;
  }
  if (!splitter.title) {
    splitter.title = "드래그하여 좌우 패널 너비 조절 (더블클릭: 기본 너비)";
  }

  let activePointerId = null;
  let startX = 0;
  let startWidth = currentWidth;
  let rafId = 0;

  const scheduleResizeNotify = () => {
    if (typeof onResize !== "function" || rafId) return;
    rafId = requestAnimationFrame(() => {
      rafId = 0;
      onResize(currentWidth);
    });
  };

  const finishDrag = () => {
    if (activePointerId === null) return;
    activePointerId = null;
    splitter.classList.remove("dragging");
    document.body.classList.remove("is-resizing");
    applyWidth(currentWidth, { persist: true });
  };

  splitter.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    activePointerId = ev.pointerId;
    startX = ev.clientX;
    startWidth = currentWidth;
    try {
      splitter.setPointerCapture?.(ev.pointerId);
    } catch {
      // ignore capture errors
    }
    splitter.classList.add("dragging");
    document.body.classList.add("is-resizing");
  });

  splitter.addEventListener("pointermove", (ev) => {
    if (activePointerId !== ev.pointerId) return;
    const cw = container.getBoundingClientRect().width;
    const clamped = clampSplitterWidth(startWidth + (ev.clientX - startX), {
      defaultWidth,
      minWidth,
      maxWidth,
      containerWidth: cw,
      reserveRight,
    });
    currentWidth = clamped;
    container.style.setProperty(cssVar, `${clamped}px`);
    scheduleResizeNotify();
  });

  splitter.addEventListener("pointerup", finishDrag);
  splitter.addEventListener("pointercancel", finishDrag);
  splitter.addEventListener("lostpointercapture", finishDrag);

  splitter.addEventListener("dblclick", () => {
    applyWidth(defaultWidth, { persist: true });
  });

  splitter.addEventListener("keydown", (ev) => {
    const step = ev.shiftKey ? 40 : 16;
    if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      applyWidth(currentWidth - step, { persist: true });
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      applyWidth(currentWidth + step, { persist: true });
    }
  });

  return {
    getWidth: () => currentWidth,
    setWidth: (px, opts) => applyWidth(px, opts),
  };
}
