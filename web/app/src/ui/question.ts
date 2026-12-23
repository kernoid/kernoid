// SPDX-License-Identifier: AGPL-3.0-or-later

/** A question and what follows it: "Remove x? Addresses on it stop working." is a heading and a sentence beneath. The
 * last question mark that ends a sentence counts, since a name in the question may have one of its own. */
export function parts(text: string): { question: string; rest: string } {
  const at = text.lastIndexOf("? ");
  return at < 0 ? { question: text, rest: "" } : { question: text.slice(0, at + 1), rest: text.slice(at + 2) };
}
