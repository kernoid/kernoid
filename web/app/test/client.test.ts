// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { createClient, url } from "../src/admin/client.js";

interface Paths {
  "/v1/things/{id}": {
    get: {
      parameters: { query?: { limit?: number; after?: string | null }; path: { id: string } };
      responses: { 200: { content: { "application/json": { name: string } } }; 404: { content: { "application/json": { title: string } } } };
    };
    put: {
      parameters: { path: { id: string } };
      requestBody: { content: { "application/json": { name: string } } };
      responses: { 204: { content?: never } };
    };
  };
}

function recording(response: () => Response): { client: ReturnType<typeof createClient<Paths>>; seen: Request[]; answers: Response[] } {
  const seen: Request[] = [];
  const answers: Response[] = [];
  const client = createClient<Paths>({
    credentials: "same-origin",
    headers: () => ({ "kernoid-csrf": "1" }),
    onResponse: (answer) => answers.push(answer),
    fetch: async (input, init) => {
      seen.push(new Request(new URL(String(input), "https://kernoid.test"), init));
      return response();
    },
  });
  return { client, seen, answers };
}

describe("the administration's client", () => {
  it("puts path parameters in as one segment each, and leaves empty query values out", () => {
    expect(url("/v1/things/{id}", { path: { id: "a/b c" }, query: { limit: 5, after: null, none: undefined, q: "x&y=z" } })).toBe(
      "/v1/things/a%2Fb%20c?limit=5&q=x%26y%3Dz",
    );
    expect(url("/v1/things/{id}")).toBe("/v1/things/{id}");
    expect(() => url("/v1/things", { query: { list: [1, 2] } })).toThrow();
  });

  it("sends its headers, and JSON only with a body", async () => {
    const { client, seen } = recording(() => new Response(null, { status: 204 }));
    const result = await client.PUT("/v1/things/{id}", { params: { path: { id: "1" } }, body: { name: "n" } });
    expect(result).toEqual({ data: undefined, response: expect.any(Response) });
    const put = seen[0]!;
    expect(put.method).toBe("PUT");
    expect(put.headers.get("kernoid-csrf")).toBe("1");
    expect(put.headers.get("content-type")).toBe("application/json");
    expect(put.credentials).toBe("same-origin");
    expect(await put.text()).toBe('{"name":"n"}');

    const { client: reader, seen: read } = recording(() => Response.json({ name: "n" }));
    const answer = await reader.GET("/v1/things/{id}", { params: { path: { id: "1" }, query: { limit: 2 } } });
    expect("data" in answer && answer.data).toEqual({ name: "n" });
    expect(read[0]!.headers.get("content-type")).toBeNull();
    expect(new URL(read[0]!.url).search).toBe("?limit=2");
  });

  it("answers a failure with its problem details, or its text", async () => {
    const { client, answers } = recording(() => Response.json({ title: "gone" }, { status: 404 }));
    const problem = await client.GET("/v1/things/{id}", { params: { path: { id: "1" } } });
    expect("error" in problem && problem.error).toEqual({ title: "gone" });
    expect(answers[0]!.status).toBe(404);

    const { client: plain } = recording(() => new Response("bad gateway", { status: 502 }));
    const text = await plain.GET("/v1/things/{id}", { params: { path: { id: "1" } } });
    expect("error" in text && text.error).toBe("bad gateway");
  });
});
