# A to-do app on kernoid

Lists and tasks, kept at the kernoid of whoever logs in: add, complete, rename, delete, filter; what changes on another
device shows at once; without a connection it shows what it had. It asks for the scope `urn:kernoid:data:tasks` only, so
it never sees the person's mail, calendars or files.

It uses no framework: three files of TypeScript over plain elements, so that everything there is to learn in it is the
SDK – and so that it carries over to whatever framework you use.

| File | Holds |
|---|---|
| `src/main.ts` | logging in and out, finding the account |
| `src/store.ts` | the lists and tasks: synchronised, changed, listened to; what is said when something fails |
| `src/view.ts` | the page |

## Look at it without a server

In a checkout of kernoid's repository:

```sh
cd kit/ts
pnpm install
cd examples/todo
pnpm run demo
```

This runs the app on a kernoid in memory. In the browser's console, `fake.offline = true` cuts the connection.

## Run it on your kernoid

You need Node 24 or later, a kernoid with tasks – 0.10.0 or later. **OPEN:** its tasks and their scope are not
released yet; until then use the demo –, and someone who may register applications in your tenant.

1. **Copy this folder** to where you like and install:

   ```sh
   npm install
   ```

2. **Register the app** at kernoid as a *public* application (it has no secret – a page cannot keep one), in a project
   of your tenant. On the server:

   ```sh
   kernoid project add <TENANT> --name "To do"          # prints the project's id
   kernoid app add <PROJECT> --name "To do" --public \
     --redirect-uri http://localhost:5173/ \
     --post-logout-redirect-uri http://localhost:5173/   # prints the client id
   ```

   or over the [API](https://kernoid.dev/connect-your-app/#register-the-application).

3. **Say which kernoid**: copy `.env.example` to `.env.local` and fill in the instance's address and the client id.

4. **Start it** and open <http://localhost:5173/>:

   ```sh
   npm run dev
   ```

To put it on the web, register its address (`https://todo.example.org/`) as a further redirect URI, run `npm run build`
and serve `dist/` as static files.

| It says | Because |
|---|---|
| nothing but an error at kernoid | the redirect URI is not registered exactly so, down to the last `/` |
| “kernoid cannot be reached” | the address in `.env.local` is wrong, or not `https://` |
| “this login has no account with urn:ietf:params:jmap:tasks” | this kernoid has no tasks yet, or its calendars are off |

## What it leaves out

Due dates, alerts, sharing, and completing one day of a task that repeats (it shows such a task, but does not tick it).
Changes made without a connection are not kept for later: the app says so and leaves the text where it is.
