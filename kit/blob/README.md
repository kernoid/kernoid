<!-- SPDX-License-Identifier: MIT -->
# kernoid-blob

Originals stored by their SHA-256 hash and checked on every read: the trait `Blobs`, in memory, in a folder, and – features `object`, `s3` – in an object store: S3, or a folder of one machine (`objects::FolderObjects`). Streamed in and out for large originals.

- **Written only as announced:** `Blobs::put_verified` takes the length and the hash a sender announced and keeps nothing
  of anything else (`BlobError::Mismatch`); it stops as soon as more comes than announced (`BlobError::TooLarge`). For a
  request's body, `put_stream_verified` (feature `object`) does the same with a stream, in every store.
- **Presigned S3 URLs** (`presign_get`, `presign_put`) let others read and write originals without the store's credentials.
  If they reach the storage at another address than the program does, `S3Config::public_endpoint` names it – by path or
  by the bucket's own host. The signature covers host and path, so a proxy in between must leave both as they are.

Part of kernoid's foundation ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
