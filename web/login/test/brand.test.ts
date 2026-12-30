// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it, vi } from "vitest";

/** The page's texts, on a page whose head has this `<meta name="kernoid-brand">`. */
async function texts(meta: { content: string; logo: boolean } | null, lang: string) {
  vi.resetModules();
  vi.stubGlobal("window", { location: { search: `?lang=${lang}` } });
  vi.stubGlobal("document", {
    querySelector: (selector: string) =>
      meta && selector === 'meta[name="kernoid-brand"]' ? { content: meta.content, hasAttribute: (name: string) => name === "data-logo" && meta.logo } : null,
  });
  return { ...(await import("../src/i18n.js")), ...(await import("../../brand.js")) };
}

afterEach(() => vi.unstubAllGlobals());

describe("whose login page it is", () => {
  it("is kernoid's without a brand", async () => {
    const { brand, t } = await texts(null, "en");
    expect(brand).toBeUndefined();
    expect(t("Log in – {product}")).toBe("Log in – kernoid");
  });

  it("is the program's, in all languages and as the name is written", async () => {
    const german = await texts({ content: "Noten & {name}", logo: true }, "de");
    expect(german.brand).toEqual({ name: "Noten & {name}", logo: true });
    expect(german.t("Your account – {product}")).toBe("Ihr Konto – Noten & {name}");
    expect(german.t("{product} cannot be reached right now.")).toBe("Noten & {name} ist gerade nicht erreichbar.");
    const polish = await texts({ content: "Noten & {name}", logo: true }, "pl");
    expect(polish.brand).toEqual({ name: "Noten & {name}", logo: true });
    expect(polish.t("Your account – {product}")).toBe("Twoje konto – Noten & {name}");
    expect(polish.t("{product} cannot be reached right now.")).toBe("Noten & {name} jest teraz nieosiągalny.");
    const english = await texts({ content: "Notes", logo: false }, "en");
    expect(english.brand?.logo).toBe(false);
    expect(english.t("Continue as {name}", { name: "Ada" })).toBe("Continue as Ada");
  });
});
