// SPDX-License-Identifier: AGPL-3.0-or-later
// Reminders of tasks (KPR 0004, 15) while the app is open: kernoid says which task, the app looks up its title and shows
// it – on the page, and as a notification of the browser if the page is not in front. With Web Push the service worker
// does the latter.

import type { Task, TaskAlert } from "@kernoid/sdk";

import { locale, t } from "../i18n.js";
import { type Jmap, TASKS } from "../jmap.js";
import { notificationsWanted, pushed } from "../mail/notify.svelte.js";
import { toast } from "../ui/toasts.svelte.js";
import { dueAt } from "./model.js";

export async function remind(jmap: Jmap, alert: TaskAlert): Promise<void> {
  const id = alert.recurrenceId ? `${alert.taskId}_${alert.recurrenceId.replaceAll(/[-:]/g, "")}` : alert.taskId;
  const properties = ["title", "due", "start", "timeZone", "showWithoutTime"];
  const { list } = await jmap.call<{ list: Task[] }>([TASKS], "Task/get", { accountId: alert.accountId, ids: [id], properties });
  const task = list[0];
  if (!task) return;
  const title = task.title || t("(no title)");
  const due = dueAt({ ...task, due: task.due ?? task.start } as Task);
  const when = !due ? "" : task.showWithoutTime ? due.toLocaleDateString(locale) : due.toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
  const show = (): void => {
    window.location.hash = `#/tasks/${id}`;
  };
  toast(`${t("Reminder")}: ${title}${when ? ` – ${when}` : ""}`, { seconds: 30, action: { label: t("Show"), run: show } });
  if (document.hasFocus() || !notificationsWanted() || pushed() || Notification.permission !== "granted") return;
  const notification = new Notification(title, { body: when ? `${t("Reminder")} – ${when}` : t("Reminder"), tag: `task:${id}` });
  notification.onclick = () => {
    window.focus();
    show();
    notification.close();
  };
}
