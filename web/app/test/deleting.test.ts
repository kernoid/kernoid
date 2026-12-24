// SPDX-License-Identifier: AGPL-3.0-or-later
// Deleting mail says what it does: into the Trash, or – from there, and where no Trash shows – for good, once asked.
import { expect, it, vi } from "vitest";

import type { Jmap } from "../src/jmap.js";
import { deletesForGood, emailsQuestion, folderQuestion } from "../src/mail/deleting.js";
import { type Mailbox, destroyMailbox } from "../src/mail/model.js";

const box = (id: string, totalEmails = 0) => ({ id, name: "Plans", totalEmails }) as Mailbox;
const trash = box("trash");

it("emails go to the Trash without a question", () => {
  expect(deletesForGood("inbox", trash)).toBe(false);
  expect(emailsQuestion(3, "inbox", trash)).toBeUndefined();
});

it("emails go for good from the Trash, or where none shows, and only once asked", () => {
  expect(deletesForGood("trash", trash)).toBe(true);
  expect(emailsQuestion(1, "trash", trash)).toBe("Delete this email for good?");
  expect(deletesForGood("inbox", undefined)).toBe(true);
  expect(emailsQuestion(1, "inbox", undefined)).toBe("Delete this email for good? This mailbox shows you no Trash.");
  expect(emailsQuestion(3, "inbox", undefined)).toBe("Delete 3 emails for good? This mailbox shows you no Trash.");
});

it("a folder names the Trash only where there is one", () => {
  expect(folderQuestion(box("old", 2), trash)).toEqual({ text: "Delete the folder Plans? Its 2 emails go to the Trash.", action: "Delete" });
  expect(folderQuestion(box("old", 2), undefined)).toEqual({
    text: "Delete the folder Plans for good? Its 2 emails are lost with it: this mailbox shows you no Trash.",
    action: "Delete for good",
  });
  expect(folderQuestion(box("old"), undefined)).toEqual({ text: "Delete the folder Plans?", action: "Delete" });
});

it("a folder takes its emails with it only where that was asked", async () => {
  const destroy = vi.fn(async (..._: unknown[]) => undefined);
  const jmap = { destroy, call: async () => ({ ids: [] }) } as unknown as Jmap;
  const removes = async (total: number, target?: Mailbox) => {
    await destroyMailbox(jmap, "a", box("old", total), target);
    return destroy.mock.lastCall?.[4];
  };
  expect(await removes(2)).toEqual({ onDestroyRemoveEmails: true });
  expect(await removes(0)).toEqual({ onDestroyRemoveEmails: false });
  expect(await removes(2, trash)).toEqual({ onDestroyRemoveEmails: false });
});
