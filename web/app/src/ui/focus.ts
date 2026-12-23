// SPDX-License-Identifier: AGPL-3.0-or-later
// Where the keyboard is: Svelte's `autofocus` leaves it on the button that opened a dialog.

/** `{@attach focused}` – the element takes the keyboard when it appears. */
export function focused(element: HTMLElement): void {
  element.focus();
}
