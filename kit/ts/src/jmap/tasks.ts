// SPDX-License-Identifier: MIT
// Tasks and task lists: draft-ietf-jmap-tasks-07 as KPR 0004, 10 to 21 takes it, a Task as JSCalendar 2.0 of
// draft-ietf-calext-jscalendarbis-23.
//
// OPEN: written from the KPR and tested against a server in memory (test/fake.ts), since kernoid's own is built in the
// same release. To check against it: what `Task/get` leaves out when a property has its default, the ids of instances,
// `kernoid:external`, the errors' `properties`. `TaskNotification`, `shareWith` and alerts come with stages 2 and 3.

import type { CalendarAlert, CalendarObject, Open } from "./jscalendar.js";
import type { Duration, Id, LocalDateTime, SetOf, TimeZoneId, UtcDate } from "./types.js";

/** The account capability `urn:ietf:params:jmap:tasks`. */
export interface TasksCapability {
  /** 1 on kernoid: a task lies in one list. */
  maxTaskListsPerTask: number | null;
  minDateTime: UtcDate;
  maxDateTime: UtcDate;
  maxExpandedQueryDuration: Duration;
  mayCreateTaskList: boolean;
}

export interface TaskListRights {
  mayReadItems: boolean;
  mayWrite: boolean;
  mayUpdatePrivate: boolean;
  mayShare: boolean;
  mayDelete: boolean;
}

export interface TaskList {
  id: Id;
  name: string;
  description: string | null;
  color: string | null;
  sortOrder: number;
  isSubscribed: boolean;
  isVisible: boolean;
  /** Where a new task goes when nothing else says so. Changed with `onSuccessSetIsDefault`. */
  isDefault: boolean;
  defaultAlertsWithTime: Record<Id, CalendarAlert> | null;
  defaultAlertsWithoutTime: Record<Id, CalendarAlert> | null;
  timeZone: TimeZoneId | null;
  /** By principal. */
  shareWith: Record<Id, TaskListRights> | null;
  myRights: TaskListRights;
}

export type TaskListCreate = Pick<TaskList, "name"> & Partial<Omit<TaskList, "id" | "isDefault" | "myRights">>;

export interface TaskListSetArgs {
  /** Destroy a list although it has tasks – and them with it. */
  onDestroyRemoveTasks?: boolean;
  /** Make this list (an id, or `#<creation id>`) the default if everything else worked. */
  onSuccessSetIsDefault?: Id | null;
}

export type Progress = Open<"needs-action" | "in-process" | "completed" | "failed" | "cancelled">;

/** What a program that manages the task elsewhere keeps with it (KPR 0004, 20). Everyone who may read the task reads it. */
export interface ExternalReference {
  /** The task's id in the program. */
  id: string;
  /** The program's own state. */
  status?: string | null;
  /** `https` only. Written by a program: treat it like any link in content. */
  url?: string | null;
  values?: Record<string, string | number | boolean>;
}

export interface Task extends CalendarObject {
  id: Id;
  "@type": "Task";
  /** Of an instance (`expandRecurrences`): the task it belongs to. */
  baseTaskId?: Id | null;
  /** One list, `{ [id]: true }`; another one moves the task. */
  taskListIds: SetOf<Id>;
  sortOrder?: number;
  start?: LocalDateTime;
  due?: LocalDateTime;
  estimatedDuration?: Duration;
  /** 0 to 100. */
  percentComplete?: number;
  /** Absent: see `progressOf`. */
  progress?: Progress;
  /** Tasks with a name in common belong together. */
  "kernoid:refIds"?: SetOf;
  /** By the program's project. A token writes only its own project's entry. */
  "kernoid:external"?: Record<Id, ExternalReference>;
}

/** What a new task needs: its list. The server sets `uid`, `created` and `updated`. */
export type TaskCreate = Pick<Task, "taskListIds"> & Partial<Omit<Task, "id" | "baseTaskId" | "updated">>;

export interface TaskGetArgs {
  recurrenceOverridesBefore?: UtcDate | null;
  recurrenceOverridesAfter?: UtcDate | null;
  timeZone?: TimeZoneId;
}

export interface TaskFilter {
  inTaskList?: Id;
  /** Due – or without a due date, started – at or after this. */
  after?: LocalDateTime;
  /** Started – or without a start, due – before this. */
  before?: LocalDateTime;
  /** One of these. */
  progress?: Progress[];
  text?: string;
  title?: string;
  description?: string;
  uid?: string;
  /** Tasks whose own `relatedTo` names this `uid` (KPR 0004, 21). */
  relatedTo?: { uid: string; relation?: string };
  /** Tasks with an entry of this program (KPR 0004, 21). */
  external?: { program: Id; id?: string };
}

export type TaskSort =
  | "id"
  | "uid"
  | "due"
  | "start"
  | "sortOrder"
  | "priority"
  | "progress"
  | "percentComplete"
  | "created"
  | "updated";

export interface TaskQueryArgs {
  /** One id for each instance of a recurring task; needs `after` and `before` in a plain filter. */
  expandRecurrences?: boolean;
  /** The zone of the filter's dates and of tasks without one. Give the person's. */
  timeZone?: TimeZoneId;
}

/** Someone else created, changed or destroyed a task in a list the person subscribes to. */
export interface TaskNotification {
  id: Id;
  created: UtcDate;
  changedBy: { name: string; email: string | null; principalId: Id | null };
  type: "created" | "updated" | "destroyed";
  taskId: Id;
  task: Partial<Task>;
  taskPatch?: Record<string, unknown>;
}

export interface TaskNotificationFilter {
  after?: UtcDate | null;
  before?: UtcDate | null;
  type?: TaskNotification["type"];
  taskIds?: Id[] | null;
}

/** Pushed when an alert of a task is due (draft-ietf-jmap-tasks, 5.4). */
export interface TaskAlert {
  "@type": "TaskAlert";
  accountId: Id;
  taskId: Id;
  uid: string;
  recurrenceId: LocalDateTime | null;
  alertId: string;
}

/** How far a task is: its `progress`, or what its participants' say (jscalendarbis-23, 4.2.5). */
export function progressOf(task: Pick<Task, "progress" | "participants">): Progress {
  if (task.progress) return task.progress;
  const all = Object.values(task.participants ?? {}).flatMap((one) => (one.progress ? [one.progress] : []));
  if (all.length > 0 && all.every((progress) => progress === "completed")) return "completed";
  if (all.includes("failed")) return "failed";
  if (all.includes("in-process")) return "in-process";
  return "needs-action";
}
