// SPDX-License-Identifier: AGPL-3.0-or-later
// What deleting mail does, and what is asked before: it goes to the Trash, but for good from there – and where no Trash
// shows, as in a shared mailbox whose Trash is not shared.

import { counted, t } from "../i18n.js";
import type { Mailbox } from "./model.js";

/** Whether deleting emails of the mailbox `from` takes them away for good. */
export function deletesForGood(from: string | undefined, trash: Mailbox | undefined): boolean {
  return !trash || trash.id === from;
}

/** What is asked before `count` emails of the mailbox `from` are deleted; nothing if they only go to the Trash. */
export function emailsQuestion(count: number, from: string | undefined, trash: Mailbox | undefined): string | undefined {
  if (!deletesForGood(from, trash)) return undefined;
  const question = counted(count, "Delete this email for good?", "Delete {count} emails for good?");
  return trash ? question : `${question} ${t("This mailbox shows you no Trash.")}`;
}

/** What is asked before a folder is deleted, and what its button says. */
export function folderQuestion(box: Mailbox, trash: Mailbox | undefined): { text: string; action: string } {
  const values = { name: box.name };
  if (box.totalEmails === 0) return { text: t("Delete the folder {name}?", values), action: t("Delete") };
  if (trash) {
    return {
      text: counted(box.totalEmails, "Delete the folder {name}? Its one email goes to the Trash.", "Delete the folder {name}? Its {count} emails go to the Trash.", values),
      action: t("Delete"),
    };
  }
  return {
    text: counted(
      box.totalEmails,
      "Delete the folder {name} for good? Its one email is lost with it: this mailbox shows you no Trash.",
      "Delete the folder {name} for good? Its {count} emails are lost with it: this mailbox shows you no Trash.",
      values,
    ),
    action: t("Delete for good"),
  };
}
