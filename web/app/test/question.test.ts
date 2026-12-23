// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { parts } from "../src/ui/question.js";

describe("a question before something is done", () => {
  it("is a heading and what follows from a yes", () => {
    expect(parts("Remove example.org? Addresses on it stop working.")).toEqual({ question: "Remove example.org?", rest: "Addresses on it stop working." });
    expect(parts("Delete this?")).toEqual({ question: "Delete this?", rest: "" });
  });

  it("keeps a name with a question mark in the heading", () => {
    expect(parts("Delete the group Who? Me?")).toEqual({ question: "Delete the group Who?", rest: "Me?" });
    expect(parts("Deactivate Who? Me? It can no longer log in.")).toEqual({ question: "Deactivate Who? Me?", rest: "It can no longer log in." });
  });
});
