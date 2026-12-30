// SPDX-License-Identifier: MIT
// What the page and its worker say to each other. Types alone: worker.ts may import nothing.

/** Which pixels of a page (from 0) to draw, at `scale` pixels for a point. */
export interface Region {
  page: number;
  scale: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

/** What a picture lacks although it could be drawn. */
export interface Missing {
  /** Text whose font the file does not bring: a browser hands out no fonts of the system. */
  fonts: boolean;
  /** Pictures that cannot be read. */
  images: boolean;
  /** Something else that cannot be read, or that would cost too much. */
  parts: boolean;
}

/** Why a file or a page is not shown. */
export type Reason = "unreadable" | "password" | "too-large" | "too-slow" | "failed" | "closed";

export type Asked = { module: WebAssembly.Module; file: ArrayBuffer } | { region: Region };
export type Answer =
  | { sizes: [number, number][] }
  | { bitmap: ImageBitmap; missing: Missing; memory: number }
  | { failed: Reason };
