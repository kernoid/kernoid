// SPDX-License-Identifier: AGPL-3.0-or-later
// /login/device: a device without a browser – kernoid's terminal app – shows a user code (RFC 8628). The person logs
// in here, enters the code and answers the device's login like any auth request; kernoid sends the browser back here
// with #done or #declined.

import { type KernoidError } from "@kernoid/sdk";

import { showLogin } from "./factors.js";
import { answer } from "./flow.js";
import { t } from "./i18n.js";
import { show } from "./screen.svelte.js";
import Choice from "./screens/Choice.svelte";
import DeviceCode from "./screens/DeviceCode.svelte";
import { client, currentSession } from "./session.js";

export async function device(): Promise<void> {
  const outcome = window.location.hash.slice(1);
  if (outcome === "done") {
    return show(Choice, { title: t("Your device is logged in"), notice: { text: t("You can go back to your device now."), kind: "info" } });
  }
  if (outcome === "declined") {
    return show(Choice, { title: t("Login declined"), notice: { text: t("Your device was not logged in."), kind: "info" } });
  }
  const code = new URLSearchParams(window.location.search).get("user_code") ?? "";
  // The code stays out of the address bar and the history once it is in the field.
  window.history.replaceState(null, "", window.location.pathname);
  const ask = (notice?: string): void =>
    show(DeviceCode, {
      code,
      enter: async (entered: string): Promise<void> => {
        let id: string;
        try {
          id = await client.enterUserCode(entered);
        } catch (error) {
          if ((error as KernoidError).kind !== "not-found") throw error;
          return ask(t("This code is not valid. Check it on your device, or start the login there again."));
        }
        return answer(id);
      },
      ...(notice ? { notice } : {}),
    });
  if (await currentSession()) return ask();
  return showLogin(async () => ask(), { notice: t("Log in to connect your device.") });
}
