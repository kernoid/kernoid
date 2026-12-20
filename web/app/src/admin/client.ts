// SPDX-License-Identifier: AGPL-3.0-or-later
// A REST client typed after the OpenAPI document: `paths` as openapi-typescript writes it (api-types.ts) says, for
// each path and method, the path and query parameters, the JSON body and the JSON answers. A call puts the path
// parameters into the path, the query into the URL and the body as JSON, and answers with the data of a success or
// the error of a failure – the problem details as JSON, or the text when it is not JSON.

export type Method = "get" | "put" | "post" | "delete" | "patch";

/** The paths that have an operation for the method. */
export type PathsFor<Paths, M extends Method> = {
  [P in keyof Paths]: Paths[P] extends Record<M, object> ? P : never;
}[keyof Paths] &
  string;

type Operation<Paths, P extends keyof Paths, M extends Method> = Paths[P] extends Record<M, infer O> ? O : never;

/** The path and query parameters an operation has, as optional as the document makes them. */
type ParamsOf<O> = O extends { parameters: infer P }
  ? { [K in keyof P as K extends "path" | "query" ? ([P[K]] extends [undefined] ? never : K) : never]: P[K] }
  : object;

type BodyOf<O> = O extends { requestBody: { content: { "application/json": infer B } } }
  ? { body: B }
  : O extends { requestBody?: { content: { "application/json": infer B } } }
    ? [B] extends [never]
      ? object
      : { body?: B }
    : object;

type ParamsPart<O> = keyof ParamsOf<O> extends never ? object : object extends ParamsOf<O> ? { params?: ParamsOf<O> } : { params: ParamsOf<O> };

/** What a call takes besides its path. */
export type Init<O> = ParamsPart<O> & BodyOf<O>;

type Success = 200 | 201 | 202 | 203 | 204 | 205 | 206;
type Json<R> = R extends { content: { "application/json": infer D } } ? D : undefined;

/** The JSON of an operation's successful answers (`undefined` for those without a body). */
export type DataOf<O> = O extends { responses: infer R } ? { [S in keyof R & Success]: Json<R[S]> }[keyof R & Success] : never;
/** The JSON of an operation's failures. */
export type ErrorOf<O> = O extends { responses: infer R } ? { [S in Exclude<keyof R, Success>]: Json<R[S]> }[Exclude<keyof R, Success>] : never;

export type Result<O> = { data: DataOf<O>; response: Response } | { error: ErrorOf<O> | string | undefined; response: Response };

type Args<O> = object extends Init<O> ? [init?: Init<O>] : [init: Init<O>];

type Call<Paths, M extends Method> = <P extends PathsFor<Paths, M>>(path: P, ...init: Args<Operation<Paths, P, M>>) => Promise<Result<Operation<Paths, P, M>>>;

export interface Client<Paths> {
  GET: Call<Paths, "get">;
  PUT: Call<Paths, "put">;
  POST: Call<Paths, "post">;
  PATCH: Call<Paths, "patch">;
  DELETE: Call<Paths, "delete">;
}

export interface ClientOptions {
  /** Headers every request carries, asked for each request. */
  headers?: () => Record<string, string>;
  /** Sees every answer before it is read. */
  onResponse?: (response: Response) => void;
  credentials?: RequestCredentials;
  fetch?: typeof fetch;
}

/** The path with its parameters put in (each encoded as one segment), and the query. */
export function url(path: string, params?: { path?: object; query?: object }): string {
  const values = (params?.path ?? {}) as Record<string, unknown>;
  let result = path.replace(/\{([^{}]+)\}/g, (whole, name: string) => {
    const value = values[name];
    if (value === undefined || value === null) return whole;
    return encodeURIComponent(String(value));
  });
  const search: string[] = [];
  for (const [name, value] of Object.entries((params?.query ?? {}) as Record<string, unknown>)) {
    if (value === undefined || value === null) continue;
    if (typeof value === "object") throw new Error(`the query parameter ${name} is not a single value`);
    search.push(`${name}=${encodeURIComponent(String(value))}`);
  }
  const query = search.join("&");
  if (query) result += `?${query}`;
  return result;
}

export function createClient<Paths>(options: ClientOptions = {}): Client<Paths> {
  async function call(method: string, path: string, init?: { params?: { path?: object; query?: object }; body?: unknown }): Promise<Result<never>> {
    const headers = new Headers(options.headers?.());
    const request: RequestInit = { method, headers, redirect: "follow" };
    if (options.credentials) request.credentials = options.credentials;
    if (init?.body !== undefined) {
      headers.set("content-type", "application/json");
      request.body = JSON.stringify(init.body);
    }
    const response = await (options.fetch ?? fetch)(url(path, init?.params), request);
    options.onResponse?.(response);
    const length = response.headers.get("content-length");
    if (response.status === 204 || length === "0") {
      return response.ok ? { data: undefined as never, response } : { error: undefined, response };
    }
    const text = await response.text();
    if (response.ok) return { data: (text ? JSON.parse(text) : undefined) as never, response };
    let error: unknown = text;
    try {
      error = JSON.parse(text);
    } catch {
      // Not JSON: the text says it.
    }
    return { error: error as never, response };
  }
  const method =
    (name: string) =>
    (path: string, init?: { params?: { path?: object; query?: object }; body?: unknown }): Promise<Result<never>> =>
      call(name, path, init);
  return {
    GET: method("GET"),
    PUT: method("PUT"),
    POST: method("POST"),
    PATCH: method("PATCH"),
    DELETE: method("DELETE"),
  } as unknown as Client<Paths>;
}
