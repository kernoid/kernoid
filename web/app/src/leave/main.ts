// SPDX-License-Identifier: AGPL-3.0-or-later
// Where a link of a mail leads, before it is followed: leave.html#<address> (LeavePage.svelte).

import { mount } from "svelte";

import { setDocumentLanguage } from "../i18n.js";
import LeavePage from "./LeavePage.svelte";
import "../style.css";
import "../theme.svelte.js";

setDocumentLanguage();
// Another link in the same tab: start over.
window.addEventListener("hashchange", () => window.location.reload());
const target = document.getElementById("app");
if (target) mount(LeavePage, { target });
