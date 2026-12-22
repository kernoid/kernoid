// SPDX-License-Identifier: MIT
// A service that hears of kernoid's administration: WEBHOOK_SECRET=whsec_… node receiver.mjs
import { createServer } from "node:http";
import { verifyWebhook, WebhookError } from "@kernoid/sdk";

const seen = new Set(); // In a real service: a table, kept for a few days.

const server = createServer(async (request, response) => {
  const answer = (status) => response.writeHead(status).end();
  if (request.method !== "POST") return answer(405);
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 8192) return answer(413); // kernoid sends at most 4 KiB.
    chunks.push(chunk);
  }
  try {
    // The bytes as they came – JSON parsed and written again has another signature.
    const { id, event } = await verifyWebhook(request.headers, Buffer.concat(chunks), process.env.WEBHOOK_SECRET);
    if (!seen.has(id)) {
      seen.add(id);
      // Note it down, answer, and do the work afterwards.
      console.log(event.type, event.data.aggregate.type, event.data.aggregate.id);
    }
    answer(204);
  } catch (error) {
    if (!(error instanceof WebhookError)) console.error(error);
    answer(error instanceof WebhookError ? 401 : 500);
  }
});
server.listen(Number(process.env.PORT ?? 3000), "127.0.0.1", () => console.log("listening", server.address().port));
