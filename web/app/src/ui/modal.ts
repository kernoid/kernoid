// SPDX-License-Identifier: AGPL-3.0-or-later
// The keyboard in a modal dialog: it starts inside, Escape closes it, Tab goes round within it, and afterwards the keyboard is where it was
// before. Of several open ones – a question over the form it is about – all this is about the last.

const stack: object[] = [];

const stops = (overlay: HTMLElement): HTMLElement[] =>
  [...overlay.querySelectorAll<HTMLElement>("a[href], button, input, select, textarea, summary, [tabindex='0'], [contenteditable='true']")].filter(
    (element) => !element.matches(":disabled") && element.offsetParent !== null,
  );

/** `{@attach modal(close)}` on what covers the page. Made with the component, so that it knows what opened it. */
export function modal(close: () => void): (overlay: HTMLElement) => () => void {
  const opener = document.activeElement;
  return (overlay) => {
    const self = {};
    stack.push(self);
    // What stands inside has had its turn (`focused`).
    if (!overlay.contains(document.activeElement)) (overlay.querySelector<HTMLElement>("input:not(:disabled), select, textarea") ?? stops(overlay)[0])?.focus();
    /** Caught on its way down, so that nothing beneath – a dialog, the inbox – sees an Escape that was for this one. */
    const key = (event: KeyboardEvent): void => {
      if (stack.at(-1) !== self) return;
      if (event.key === "Escape") {
        event.stopImmediatePropagation();
        close();
      } else if (event.key === "Tab") {
        const all = stops(overlay);
        const at = document.activeElement;
        const inside = at !== overlay && overlay.contains(at);
        const next = event.shiftKey ? all.at(-1) : all[0];
        if (next && (!inside || at === (event.shiftKey ? all[0] : all.at(-1)))) {
          event.preventDefault();
          next.focus();
        }
      }
    };
    window.addEventListener("keydown", key, true);
    return () => {
      window.removeEventListener("keydown", key, true);
      stack.splice(stack.indexOf(self), 1);
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  };
}
