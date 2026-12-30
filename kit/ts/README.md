# @kernoid/sdk

The TypeScript SDK of [kernoid](https://kernoid.org), the free core for mail, identity and files. Build a web app on
someone's kernoid: log people in, and read and change their mail, calendars, contacts, files and tasks – as far as they
let you.

- **Login** with OpenID Connect for apps without a server (PKCE), tokens kept and renewed safely across tabs.
- **JMAP**, typed: several calls in one request, references between them, synchronisation, uploads and downloads with
  progress, errors with a type, the server's limits kept.
- **Push** for apps of any origin.
- **Webhooks**, checked on your program's server (`verifyWebhook`).
- **The session API**, for a login page or account page of your own.
- **A client of any OpenAPI description**, typed by openapi-typescript (`@kernoid/sdk/openapi`).
- **A kernoid in memory** for your tests (`@kernoid/sdk/testing`).

No runtime dependencies; ES modules with strict types. Written on web standards alone: made for current browsers, tested in
Node 24 or later. MIT.

```sh
npm install --save-exact @kernoid/sdk
```

Before version 1.0 a minor version may change the API. Use the SDK's version that goes with your kernoid.

```ts
import { BrowserLogin, JmapClient, MAIL } from "@kernoid/sdk";

const login = new BrowserLogin({
  issuer: "https://kernoid.example.org",
  clientId: "<the application's id>",
  redirectUri: `${location.origin}/`,
  scopes: ["urn:kernoid:data"],
});
await login.start();                          // back from the login, or found again
if (!login.loggedIn) await login.login();     // off to kernoid

const client = new JmapClient({ server: "https://kernoid.example.org", auth: login });
const accountId = await client.account(MAIL);

const batch = client.batch();
const newest = batch.query("Email", accountId, { sort: [{ property: "receivedAt", isAscending: false }], limit: 20 });
const emails = batch.get("Email", accountId, { ids: newest.ref("/ids"), properties: ["subject", "from"] });
await batch.send();
for (const email of emails.result.list) console.log(email.subject);
```

- [The SDK's documentation](https://kernoid.dev/sdk/)
- [Connect your app to kernoid](https://kernoid.dev/connect-your-app/): registering it, scopes, push, service accounts
- [A to-do app](https://github.com/kernoid/kernoid/tree/main/kit/ts/examples/todo) as an example, without a framework

Tasks need kernoid 0.10.0 or later.

Problems and questions: [kernoid/kernoid](https://github.com/kernoid/kernoid/issues). Security problems:
[SECURITY.md](https://github.com/kernoid/kernoid/blob/main/SECURITY.md).
