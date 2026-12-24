import { useEffect, useRef } from "react";
import type { RefObject } from "react";

const FOCUSABLE_SELECTOR = [
  'a[href]:not([tabindex="-1"])',
  'button:not([disabled]):not([tabindex="-1"])',
  'input:not([disabled]):not([type="hidden"]):not([tabindex="-1"])',
  'select:not([disabled]):not([tabindex="-1"])',
  'textarea:not([disabled]):not([tabindex="-1"])',
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

function isVisibleFocusable(el: HTMLElement): boolean {
  if (el.hasAttribute("disabled") || el.getAttribute("aria-hidden") === "true" || el.hidden) {
    return false;
  }
  if (el.closest("[hidden], [inert], [aria-hidden='true']")) {
    return false;
  }
  if (el.offsetParent !== null) return true;
  // jsdom does not compute layout (offsetParent is always null)
  return typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent);
}

function getFocusable(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    isVisibleFocusable,
  );
}

/**
 * Traps Tab/Shift+Tab keyboard focus inside a modal container and restores
 * focus to the previously focused trigger element when unmounted/closed.
 * Stores onEscape in a ref so parent re-renders never tear down the trap or
 * overwrite the captured previous trigger focus.
 */
export function useFocusTrap(
  containerRef: RefObject<HTMLElement | null>,
  active: boolean,
  onEscape?: () => void,
  shouldRestoreFocusRef?: RefObject<boolean>,
) {
  const onEscapeRef = useRef(onEscape);
  onEscapeRef.current = onEscape;

  useEffect(() => {
    if (!active) return;
    const prevFocus = document.activeElement as HTMLElement | null;
    const container = containerRef.current;

    if (container) {
      const preferred = container.querySelector<HTMLElement>("[data-autofocus]");
      const items = getFocusable(container);
      const alreadyInside = prevFocus && container.contains(prevFocus);
      if (!alreadyInside) {
        if (preferred && isVisibleFocusable(preferred)) {
          preferred.focus({ preventScroll: true });
        } else if (items.length > 0) {
          items[0].focus({ preventScroll: true });
        } else {
          container.focus({ preventScroll: true });
        }
      }
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && onEscapeRef.current) {
        e.preventDefault();
        e.stopPropagation();
        onEscapeRef.current();
        return;
      }
      if (e.key !== "Tab" || !container) return;
      const items = getFocusable(container);
      if (items.length === 0) {
        e.preventDefault();
        container.focus({ preventScroll: true });
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const cur = document.activeElement as HTMLElement | null;
      if (e.shiftKey) {
        if (!cur || cur === first || !container.contains(cur)) {
          e.preventDefault();
          last.focus();
        }
      } else {
        if (!cur || cur === last || !container.contains(cur)) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      const allowRestore = shouldRestoreFocusRef ? shouldRestoreFocusRef.current !== false : true;
      if (
        allowRestore &&
        prevFocus &&
        typeof prevFocus.focus === "function" &&
        document.contains(prevFocus)
      ) {
        prevFocus.focus({ preventScroll: true });
      }
    };
  }, [containerRef, active, shouldRestoreFocusRef]);
}
