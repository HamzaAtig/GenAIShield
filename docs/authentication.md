# Authentication

Every request needs a signed token, except `GET /actuator/health`. The API never sees a password: an
OpenID Connect provider signs and refreshes the tokens, GenAIShield only verifies them.

## What is verified

- signature, with the public keys of the issuer (RS256 only)
- `iss`: the configured issuer
- `aud`: must contain `genaishield-api`
- `exp` (required) and `nbf`, with 60 seconds of tolerance
- `sub` and `tenant_id`: required, and `tenant_id` must be a safe identifier

A refusal always gives the same `401` answer. The reason stays out of it.

## What the token gives

| Claim | Use |
|---|---|
| `sub` | user |
| `tenant_id` | tenant: the hard boundary of every search |
| `roles` | list of roles, compared with `allowedRoles` of the documents. `OPS` opens `/actuator/**` |

The old `X-Tenant-Id`, `X-User-Id` and `X-Roles` headers are ignored.

## Local tokens

Start the local Keycloak, then use the script:

```bash
docker compose -f docker/docker-compose.yml up -d
```

```bash
export TOKEN=$(scripts/dev-token.sh login alice)
```

```bash
export TOKEN=$(scripts/dev-token.sh refresh alice)
```

```bash
scripts/dev-token.sh logout alice
```

| User | Tenant | Roles |
|---|---|---|
| `alice` | `tenant-a` | `USER` |
| `hana` | `tenant-a` | `USER`, `HR` |
| `bob` | `tenant-b` | `USER` |
| `oscar` | `tenant-a` | `OPS` |

Their passwords are in `docker/keycloak/genaishield-realm.json`. They are for this machine only.

- An access token lasts 5 minutes. After a logout, the last one still works until it ends.
- A refresh token works once and is replaced each time. A session ends after 30 minutes without use, 10 hours at most.

## Another provider

Any OpenID Connect provider works:

- `AUTH_ISSUER_URI`: address of the issuer, in `https` outside this machine
- `AUTH_AUDIENCE`: expected audience, `genaishield-api` by default

Two rules for the provider:
- Only an administrator may set `tenant_id`. A user who can edit it can read another tenant.
- Never use the realm file or the password login of this repository in production. Use the authorization code flow with PKCE.
