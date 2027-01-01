// SPDX-License-Identifier: AGPL-3.0-or-later
// Where policies are set (KPR 0027): for the instance, the tenant, or one file store or space of it – the same calls
// at other paths.

import { admin, every, need } from "../api.svelte.js";
import type { PolicyView, Preview } from "./policy.js";

export interface Scope {
  level: "operator" | "tenant" | "place";
  /** `store:<id>` or `space:<id>`. */
  place?: string;
}

const placed = (scope: Scope) => (scope.place ? { place: scope.place } : {});

export function policiesOf(scope: Scope): Promise<PolicyView[]> {
  return scope.level === "operator"
    ? every((page) => admin.GET("/v1/instance/policies", { params: { query: page } }))
    : every((page) => admin.GET("/v1/tenant/policies", { params: { query: { ...page, ...placed(scope) } } }));
}

export function putPolicy(scope: Scope, name: string, value: unknown): Promise<unknown> {
  const body = { value };
  return scope.level === "operator"
    ? need(admin.PUT("/v1/instance/policies/{name}", { params: { path: { name } }, body }))
    : need(admin.PUT("/v1/tenant/policies/{name}", { params: { path: { name }, query: placed(scope) }, body }));
}

export function removePolicy(scope: Scope, name: string): Promise<unknown> {
  return scope.level === "operator"
    ? need(admin.DELETE("/v1/instance/policies/{name}", { params: { path: { name } } }))
    : need(admin.DELETE("/v1/tenant/policies/{name}", { params: { path: { name }, query: placed(scope) } }));
}

export function previewPolicy(scope: Scope, name: string, value: unknown): Promise<Preview> {
  const body = { value };
  return scope.level === "operator"
    ? need(admin.POST("/v1/instance/policies/{name}/preview", { params: { path: { name } }, body }))
    : need(admin.POST("/v1/tenant/policies/{name}/preview", { params: { path: { name }, query: placed(scope) }, body }));
}
