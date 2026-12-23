// SPDX-License-Identifier: AGPL-3.0-or-later
// A question for a yes or no in the app's own dialog instead of the browser's `confirm()`, which some browsers block,
// which names the button "OK" whatever it does, and which does not look like the app. Sure.svelte shows it.

export interface Doubt {
  /** The question, and – after its question mark – what follows from a yes. */
  text: string;
  /** What the button does: "Delete", "Deactivate" … */
  action: string;
  /** Whether a yes takes something away: the button is red, and the keyboard starts on Cancel. */
  danger: boolean;
  /** What goes with it, line by line. */
  details: string[];
  /** A text to be typed before a yes counts, for what cannot be undone and takes much. */
  typed: string | undefined;
  answer: (yes: boolean) => void;
}

// Raw: a proxy of the question would never be the one `sure` compares with.
let open = $state.raw<{ doubt: Doubt | null }>({ doubt: null });

export function doubt(): Doubt | null {
  return open.doubt;
}

/** Asks before something is done; resolves with whether to do it. A question asked while another is open answers that
 * one with no. */
export function sure(text: string, action: string, more: { danger?: boolean; details?: string[]; typed?: string } = {}): Promise<boolean> {
  open.doubt?.answer(false);
  return new Promise((resolve) => {
    const asked: Doubt = {
      text,
      action,
      danger: more.danger ?? true,
      details: more.details ?? [],
      typed: more.typed,
      answer: (yes) => {
        if (open.doubt === asked) open = { doubt: null };
        resolve(yes);
      },
    };
    open = { doubt: asked };
  });
}
