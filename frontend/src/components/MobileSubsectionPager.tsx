import { useEffect, useRef, useState, type ReactNode, type TouchEvent } from "react";

export interface SubsectionItem {
  id: string;
  label: string;
  render: () => ReactNode;
}

interface Props {
  storageKey: string;
  items: SubsectionItem[];
  forcedActiveId?: string;
  desktopClassName?: string;
}

function useIsMobileViewport(): boolean {
  const [isMobile, setIsMobile] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth <= 860 : false
  );

  useEffect(() => {
    const mq = window.matchMedia("(max-width: 860px)");
    const onChange = () => setIsMobile(mq.matches);
    onChange();
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  return isMobile;
}

function isInteractiveTouchTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return Boolean(
    target.closest(
      "input, select, textarea, button, a, .table-wrap, iframe, pre, svg, canvas, [role='tablist'], [data-no-swipe='true']"
    )
  );
}

export function MobileSubsectionPager({
  storageKey,
  items,
  forcedActiveId,
  desktopClassName = "stack",
}: Props) {
  const isMobile = useIsMobileViewport();
  const [activeId, setActiveId] = useState<string>(() => {
    if (forcedActiveId && items.some((i) => i.id === forcedActiveId)) return forcedActiveId;
    try {
      const saved = sessionStorage.getItem(storageKey);
      if (saved && items.some((i) => i.id === saved)) return saved;
    } catch {
      // Ignore
    }
    return items[0]?.id || "";
  });
  const [history, setHistory] = useState<string[]>([]);
  const [dragOffsetX, setDragOffsetX] = useState<number>(0);

  const touchRef = useRef<{
    startX: number;
    startY: number;
    lastX: number;
    lastY: number;
    ignore: boolean;
  } | null>(null);

  useEffect(() => {
    if (forcedActiveId && items.some((i) => i.id === forcedActiveId)) {
      setActiveId(forcedActiveId);
    }
  }, [forcedActiveId, items]);

  useEffect(() => {
    try {
      if (activeId) sessionStorage.setItem(storageKey, activeId);
    } catch {
      // Ignore
    }
  }, [activeId, storageKey]);

  const activeIndex = Math.max(
    0,
    items.findIndex((i) => i.id === activeId)
  );

  function selectSubsection(nextId: string) {
    if (nextId === activeId) return;
    setHistory((prev) => [...prev, activeId]);
    setActiveId(nextId);
  }

  useEffect(() => {
    if (!isMobile) return;
    const onCloseOverlay = (e: Event) => {
      if (history.length > 0) {
        const prev = history[history.length - 1];
        setHistory((h) => h.slice(0, -1));
        setActiveId(prev);
        e.preventDefault();
      }
    };
    window.addEventListener("pg-close-overlay", onCloseOverlay);
    return () => window.removeEventListener("pg-close-overlay", onCloseOverlay);
  }, [history, isMobile]);

  if (!isMobile) {
    return (
      <div className={desktopClassName}>
        {items.map((item) => (
          <div key={item.id}>{item.render()}</div>
        ))}
      </div>
    );
  }

  function handleTouchStart(e: TouchEvent<HTMLDivElement>) {
    if (e.touches.length !== 1) {
      touchRef.current = null;
      setDragOffsetX(0);
      return;
    }
    const t = e.touches[0];
    touchRef.current = {
      startX: t.clientX,
      startY: t.clientY,
      lastX: t.clientX,
      lastY: t.clientY,
      ignore: isInteractiveTouchTarget(e.target),
    };
  }

  function handleTouchMove(e: TouchEvent<HTMLDivElement>) {
    const state = touchRef.current;
    if (!state || state.ignore || e.touches.length !== 1) return;
    const t = e.touches[0];
    state.lastX = t.clientX;
    state.lastY = t.clientY;
    const dx = t.clientX - state.startX;
    const dy = t.clientY - state.startY;
    if (Math.abs(dx) > 10 && Math.abs(dx) > Math.abs(dy) * 1.25) {
      const atStart = activeIndex === 0 && dx > 0;
      const atEnd = activeIndex === items.length - 1 && dx < 0;
      const clamped = Math.max(-90, Math.min(90, atStart || atEnd ? dx * 0.25 : dx));
      setDragOffsetX(clamped);
    }
  }

  function finishSwipe(endX?: number, endY?: number) {
    const state = touchRef.current;
    touchRef.current = null;
    setDragOffsetX(0);
    if (!state || state.ignore) return;

    const finalX = endX ?? state.lastX;
    const finalY = endY ?? state.lastY;
    const dx = finalX - state.startX;
    const dy = finalY - state.startY;

    if (Math.abs(dx) < 45 || Math.abs(dx) <= Math.abs(dy) * 1.35) {
      return;
    }
    if (dx < 0 && activeIndex < items.length - 1) {
      selectSubsection(items[activeIndex + 1].id);
    } else if (dx > 0 && activeIndex > 0) {
      selectSubsection(items[activeIndex - 1].id);
    }
  }

  function handleTouchEnd(e: TouchEvent<HTMLDivElement>) {
    const t = e.changedTouches[0];
    finishSwipe(t?.clientX, t?.clientY);
  }

  function handleTouchCancel() {
    // Android WebView can fire touchcancel during horizontal drags inside pan-y containers;
    // still honor clear horizontal swipes from last tracked coordinates.
    finishSwipe();
  }

  const currentItem = items[activeIndex] || items[0];

  return (
    <div className="stack">
      <div className="subsection-list" role="tablist" aria-label="Module Subsections">
        {items.map((item, idx) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={item.id === currentItem?.id}
            className={`subsection-item ${item.id === currentItem?.id ? "active" : ""}`}
            onClick={() => selectSubsection(item.id)}
          >
            <span>{item.label}</span>
            <span className="subsection-step">
              {idx + 1}/{items.length}
            </span>
          </button>
        ))}
      </div>

      {items.length > 1 && (
        <div className="subsection-swipe-hint">
          <span>
            Swipe left/right ({activeIndex + 1} of {items.length})
          </span>
        </div>
      )}

      <div
        className="subsection-swipe-stage"
        onTouchStart={handleTouchStart}
        onTouchMove={handleTouchMove}
        onTouchEnd={handleTouchEnd}
        onTouchCancel={handleTouchCancel}
      >
        <div
          key={currentItem?.id}
          className="subsection-pane"
          style={
            dragOffsetX !== 0
              ? { transform: `translateX(${dragOffsetX}px)`, transition: "none" }
              : undefined
          }
        >
          {currentItem?.render()}
        </div>
      </div>
    </div>
  );
}
