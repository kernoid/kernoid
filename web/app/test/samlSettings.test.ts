// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { acsFrom, acsText, attributesFrom, attributesText, certificatesFrom } from "../src/admin/saml.js";

describe("the settings of a SAML application as text", () => {
  it("keeps the numbers of addresses, also when they are put in another order", () => {
    const before = [
      { url: "https://a.example/acs", index: 0 },
      { url: "https://b.example/acs", index: 2 },
    ];
    expect(acsText(before)).toBe("https://a.example/acs\nhttps://b.example/acs");
    expect(acsFrom("https://c.example/acs\nhttps://b.example/acs\nhttps://d.example/acs\nhttps://a.example/acs", before)).toEqual([
      { url: "https://c.example/acs", index: 1 },
      { url: "https://b.example/acs", index: 2 },
      { url: "https://d.example/acs", index: 3 },
      { url: "https://a.example/acs", index: 0 },
    ]);
  });

  it("keeps what the text of an attribute does not show", () => {
    const attributes = [
      { name: "urn:oid:0.9.2342.19200300.100.1.3", name_format: "uri", friendly_name: "mail", source: "email", fixed: null },
      { name: "tenant", name_format: "unspecified", friendly_name: null, source: "fixed", fixed: 'a = "b"' },
    ];
    expect(attributesFrom(attributesText(attributes), attributes)).toEqual(attributes);
  });

  it("reads new attributes, and leaves a wrong line to kernoid to refuse", () => {
    expect(attributesFrom("https://x.example/?a=b = login\n\n groups=groups \nnothing", [])).toEqual([
      { name: "https://x.example/?a=b", name_format: "uri", friendly_name: null, source: "login", fixed: null },
      { name: "groups", name_format: "basic", friendly_name: null, source: "groups", fixed: null },
      { name: "nothing", name_format: "basic", friendly_name: null, source: "", fixed: null },
    ]);
  });

  it("splits certificates", () => {
    expect(certificatesFrom("")).toEqual([]);
    expect(certificatesFrom("-----BEGIN A\nx\n-----END A\n-----BEGIN B\ny")).toEqual(["-----BEGIN A\nx\n-----END A", "-----BEGIN B\ny"]);
  });
});
