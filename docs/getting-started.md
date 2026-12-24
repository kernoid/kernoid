---
title: Getting started
nav_order: 2
permalink: /getting-started/
---

# Getting started

This runs kernoid on one machine with Docker Compose – kernoid, PostgreSQL and [Garage](https://garagehq.deuxfleurs.fr)
as object storage – and sets up a first instance, tenant and administrator. It serves plain HTTP on `localhost:8080`,
which is fine for trying kernoid out and nothing else; see [Operations]({{ '/operations/' | relative_url }}) for TLS.

{: .note }
Compose runs the released image `ghcr.io/kernoid/kernoid:0.10.0` (`linux/amd64` and `linux/arm64`). To run the code of the checkout
instead, build it and name it in `.env`: `docker build -t kernoid:local ../..` and `KERNOID_IMAGE=kernoid:local`.
For a public machine with TLS and mail, see `deploy/test` and its README.

## Start

```sh
git clone https://github.com/kernoid/kernoid && cd kernoid/deploy/compose
cp env.example .env    # set every value; the comments in the file say how to generate them
docker compose up -d
curl --retry 10 --retry-all-errors localhost:8080/readyz
```

`readyz` answers `{"database":"ok","blob":"ok"}` once PostgreSQL and Garage are reachable. (Docker
takes connections a moment before kernoid listens, and resets them: hence the retries.) The `migrate` service has
then brought the database schema up to date – with the owner role, while kernoid itself serves with a role that has
only the rights it needs.

{: .warning }
`KERNOID_MAIN_KEY` encrypts all content. Without it, content cannot be read again: keep a copy apart from the server.

## The first instance, tenant and administrator

An **instance** is an identity provider with its own domains; a request finds its instance by the host it asked for.
A **tenant** is an organisation in an instance and owns mail domains. ([Concepts]({{ '/concepts/' | relative_url }})
explains both.) The operator sets both up with the CLI, together with the first administrator, in one step:

```sh
alias kernoid='docker compose exec kernoid kernoid'
kernoid bootstrap --host login.example.localhost --domain firma.example --administrator alice@firma.example
```

It prints the ids of what it made and a link:

```
instance         01a2…  login.example.localhost
tenant           01a2…  firma.example
administrator    01a2…  alice@firma.example
password link    http://login.example.localhost:8080/login/password#kpl1.…  (once, until …)
```

Open the link – with a browser that resolves `*.localhost` to this machine – and set Alice's password. It works once,
within 24 hours; `kernoid account password-link <account>` makes another. The operator vouches for the domain here:
nothing is checked in the DNS. Run again, the command changes nothing and says what is there, so it can stand in a
deployment script.

Alice administers the tenant and the instance (`tenant_admin`, `instance_admin`); the CLI stays for operators. Her
account page is at `http://login.example.localhost:8080/login/account`. With `--service-account <name>` the command
also makes a [service account]({{ '/login/' | relative_url }}#service-accounts) for software that administers, and
prints its secret once ([Command line]({{ '/cli/' | relative_url }}#set-up)). More instances, tenants and accounts are
single commands: `kernoid instance add`, `kernoid tenant add`, `kernoid account add`.

## Log in and administer

```sh
H='Host: login.example.localhost'
curl -H "$H" -H 'content-type: application/json' \
     -d '{"address": "alice@firma.example", "password": "…"}' localhost:8080/v1/sessions
# → {"id": …, "token": "ks1.…", …} – the token is shown once
T='Authorization: Bearer ks1.…'
curl -H "$H" -H "$T" localhost:8080/v1/tenant
curl -H "$H" -H "$T" -H 'content-type: application/json' -d '{"name": "Team"}' localhost:8080/v1/groups
```

The same in GraphQL:

```sh
curl -H "$H" -H "$T" -H 'content-type: application/json' \
     -d '{"query": "{ tenant { name domains { domain verified } } permissions { permissions } }"}' \
     localhost:8080/graphql
```

## Connect an application

Applications are OpenID Connect clients and belong to a **project** of the tenant:

```sh
curl -H "$H" -H "$T" -H 'content-type: application/json' -d '{"name": "Portal"}' localhost:8080/v1/projects
curl -H "$H" -H "$T" -H 'content-type: application/json' localhost:8080/v1/applications -d '{
  "project": "<project>", "name": "Portal", "kind": "confidential",
  "redirect_uris": ["https://portal.example/callback"]
}'
# → {"id": "<client id>", "client_secret": "kcs1.…"} – the secret is shown once
curl -H "$H" localhost:8080/.well-known/openid-configuration
```

[Login and OpenID Connect]({{ '/login/' | relative_url }}) describes the flow, scopes and claims.

## Only a relay

For the end-to-end encrypted spaces of a program, without accounts, mail or files, there is a smaller way than all of
the above: one program with one file – [A relay by itself]({{ '/relay/' | relative_url }}).
