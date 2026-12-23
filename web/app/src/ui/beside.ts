// SPDX-License-Identifier: AGPL-3.0-or-later
// A click beside a dialog closes it – one that began there. A text selected with the mouse and let go of outside the
// dialog is a click on what covers the page, too, and what was typed would be gone.

/** `{@attach beside(close)}` on what covers the page. */
export function beside(close: () => void): (overlay: HTMLElement) => () => void {
  return (overlay) => {
    let began = false;
    const down = (event: Event): void => void (began = event.target === overlay);
    const click = (event: Event): void => {
      if (began && event.target === overlay) close();
      began = false;
    };
    overlay.addEventListener("pointerdown", down);
    overlay.addEventListener("click", click);
    return () => {
      overlay.removeEventListener("pointerdown", down);
      overlay.removeEventListener("click", click);
    };
  };
}
