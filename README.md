# dearlavion-spring-authentication-service-v3

Spring Boot (Java 21) port of `dearlavion-authentication-service-v2` (NestJS), which was itself a
port of the original Java `dearlavion-authentication-service`. This service is built the same way
that original was — Maven, Spring Boot, `spring-security-crypto`'s `BCryptPasswordEncoder`, the
`jjwt` library — while carrying forward everything v2 added on top: multi-tenancy, the `active`
soft-delete flag, admin user management, and provision-secret-gated role assignment.

The **keystone** service — every other backend verifies bearer tokens against its
`POST /auth/verify`. Runs **alongside** v1 and v2 on a **new port (9082)**, multi-tenant like v2 —
one instance serves many customers, each with its own `authentication-<customer>` MongoDB database.

## Multi-tenancy (per-customer isolation)

One instance serves many customers, allowlisted in `CUSTOMERS`. The tenant is chosen per request —
the `X-Customer` header on credential endpoints, the token's `customer` claim on
`verify`/`reset-password` — and each customer's users live in an isolated
`authentication-<customer>` database, resolved dynamically per request via a `MongoTemplate` built
against that database name (not a fixed `MongoRepository`, which is bound to one database at
startup). Onboard a customer by adding its slug to `CUSTOMERS` and restarting — no new instance, no
code changes; its database and unique username/email indexes are created automatically on first
touch. See **[ONBOARDING-A-CUSTOMER.md](ONBOARDING-A-CUSTOMER.md)** for the step-by-step guide.

## Registering customers, users & admins

Same three-level model as v2: a **customer** (tenant) is config; **users** and **admins** are
created via the API, scoped by the `X-Customer` header.

Roles (`activeProfile`) are `ADMIN`, `STAFF` (both privileged) and `USER` (default). Assigning a
privileged role is gated by the `X-Provision-Secret` header (matching `PROVISION_SECRET`), so the
public signup endpoint can't self-grant admin.

```bash
# Register a regular user (always created as USER regardless of body)
curl -X POST http://localhost:9082/auth/register \
  -H 'Content-Type: application/json' -H 'X-Customer: dearlavion' \
  -d '{"username":"traveler","email":"traveler@example.com","password":"secret123"}'

# Register an admin (needs the provision secret)
curl -X POST http://localhost:9082/auth/register \
  -H 'Content-Type: application/json' -H 'X-Customer: dearlavion' \
  -H 'X-Provision-Secret: <PROVISION_SECRET>' \
  -d '{"username":"owner","email":"owner@example.com","password":"secret123","activeProfile":"ADMIN"}'
```

Without a valid `X-Provision-Secret`, both `register` and `PATCH /auth/user/{username}` silently
force/ignore the role so the user stays `USER`. If `PROVISION_SECRET` is unset, privileged roles
can't be assigned via the API at all (fail closed).

## Token & password interoperability

- **JWT**: HS256, key = the base64-decoded secret, claims `{ username, customer, sub, iat, exp }`,
  24h by default. The secret **defaults to the same key the Java v1 `JwtService` bakes in and the
  NestJS v2 `configuration.ts` falls back to** (`V1_JWT_KEY`), so v1-, v2- and v3-issued tokens
  interoperate out of the box with no configuration — same rule v2 follows. The additive `customer`
  claim is ignored by v1 verification, so tokens still verify on any of the three stacks.
  Override `JWT_SECRET` per environment: this default lives in public source, so anywhere the
  secret actually protects something it must be set explicitly.
- **Passwords**: bcrypt (Spring's `BCryptPasswordEncoder`, strength 10) — hash-compatible with
  bcryptjs (v2) and Spring's own encoder (v1), so passwords verify across all three stacks.
- Same `users` collection shape and field names, one per tenant database.

## Endpoints (`/auth`)

Credential endpoints require the `X-Customer` header; `verify`/`reset-password` read the tenant
from the token instead. An unknown/missing customer on a header-scoped call → 400.

| Method | Path | `X-Customer`? | Notes |
|---|---|---|---|
| POST | `/register?type=SIMPLE&googleToken=` | required | 200 `{message, user}`; 409 if the user exists |
| POST | `/login?type=SIMPLE` | required | 200 `{token, user}`; 401 on bad creds or deactivated account |
| POST | `/verify` | — (from token) | `{token}` → `{valid, username, email, userId, activeProfile, customer}`; 401 `{valid:false}` on any failure |
| GET | `/user/{username}` | required | user view (no password); needs a [credential](#who-may-call-authuserusername) |
| PATCH | `/user/{username}` | required | needs a [credential](#who-may-call-authuserusername); role change also requires `X-Provision-Secret` |
| POST | `/forgot-password?email=` | required | always 200; silent no-op if the email is unknown |
| POST | `/reset-password` | — (from token) | `{token, newPassword}` → 200 |
| POST | `/verify-google` | — | `{idToken}` → `{email}` |

### Who may call `/auth/user/{username}`

Both routes need one of these (a secret that is unset never matches):

| Credential | |
|---|---|
| `X-Service-Key: <SERVICE_KEY>` | another backend. This key can **change** user profiles (including email), not only look people up |
| `X-Provision-Secret: <PROVISION_SECRET>` | an operator |
| `Authorization: Bearer <login token>` | the user themselves: same username and tenant, account still allowed to sign in |

No valid credential → 401; another user's token → 403. On the security tenant, `PATCH` accepts only `X-Provision-Secret`.

## Cookie sessions, profile & lookup (for browser apps such as Dear Creative)

Additive: `POST /auth/login` and its 24h token are unchanged. These endpoints give a browser app a short
access token plus a rotating refresh token in an httpOnly, SameSite=Strict cookie. The tenant comes from
`X-Customer`, as on the other credential endpoints.

| Method | Path | Notes |
|---|---|---|
| POST | `/auth/session/login` | `{username or email, password}` → `{token, expiresIn, user}` + refresh cookie |
| POST | `/auth/session/refresh` | needs the cookie; rotates it (the old one stops working) and returns a new `{token, ...}` |
| POST | `/auth/session/logout` | revokes the cookie's token, clears the cookie (204) |
| GET | `/auth/me` | Bearer → the caller's own profile (`id, username, email, firstname, lastname, bio, image, activeProfile, customer`) |
| PATCH | `/auth/me/profile` | Bearer; `{firstname?, lastname?, bio?}`, null leaves a field alone, `""` clears the bio |
| POST | `/auth/me/verify-password` | Bearer; `{password}` → `{valid}`, for a backend to re-check the caller before a destructive action |
| POST | `/auth/internal/users/lookup` | service-to-service: `X-Service-Key` + `X-Customer`; `{ids?:[…], usernames?:[…]}` (max 200 in all) → `[{id, username, email, firstname, lastname, bio}]`, only that tenant. Not a user token, since some callers serve visitors who aren't logged in. Always 401 while `SERVICE_KEY` is unset. |

- Access tokens carry the user's id in a `uid` claim (also added to `/auth/login` tokens; v1/v2 verification ignores it).
  The Bearer endpoints above require `uid` and re-check that the user still exists and is active, which also stops a
  password-reset token (same key, no `uid`) from being used as a login.
- Refresh tokens are stored hashed in each tenant's own `refresh_tokens` collection, with a TTL index.
- `POST /auth/register` still ignores `firstname`/`lastname` (existing behaviour); set the display name afterwards
  with `PATCH /auth/me/profile`.
- Usernames and emails are stored as given, so a client that wants case-insensitive accounts must lower-case them.
- Verifying these tokens elsewhere: HS256 with the base64-decoded `JWT_SECRET`, claims `sub`/`username` (username),
  `customer`, `uid`. A backend that verifies locally will not notice a deactivated user until the access token
  expires (15 min by default); `POST /auth/verify` checks the user on every call.

## Admin user management (`/admin/users`)

Guarded locally (no HTTP round-trip to itself): decode the Bearer JWT, resolve the tenant from its
own signed `customer` claim (never a client header), require `activeProfile` ∈ `{ADMIN, STAFF}`.
No token → 401; bad/expired token → 401; wrong role → 403.

`GET /admin/users`, `GET /admin/users/{username}`, `POST /admin/users`,
`PATCH /admin/users/{username}`, `PATCH /admin/users/{username}/active`,
`PATCH /admin/users/{username}/password`.

## Roles, permissions & superadmin (`/superadmin`)

Powers `dearlavion-security-ui`. Superadmins live in a dedicated **security tenant** (`SECURITY_TENANT`, default
`security`, which must also be in `CUSTOMERS`) and are the only accounts that can act across projects.

**Model.** A *permission* is a name (`orders.read`) stored as the document id. A *role* ("Admin", "Simple User", "Guest"...) links permission keys and
has an `accountType` that is **derived**, not set: a role linking any of `BASIC_READ`/`BASIC_UPDATE`/`BASIC_DELETE` is `ADMIN` (holders get the legacy `activeProfile` ADMIN and can reach a project's admin area), any other is `USER`. The built-in Admin and User roles keep theirs. A user holds a
role by id and their access is the role's permissions, live: editing a role changes everyone who has it.

- **Permissions** live in one collection, `permissions`, in the security tenant's database:
  `{_id, description, builtIn, projects, createdBy, createdAt}`. `projects` is `["ALL"]`, a list of projects, or empty (no role can link it yet).
- **Roles: defaults vs project's own.** Roles created with no customer are **defaults** (stored in the security tenant's database) and
  every project inherits them. A default role can only link permissions open to `ALL`; a project's role also those listing that project.
  Role names can't clash between the defaults and a project.
- **Built-in roles.** `Admin` (account type ADMIN, links `BASIC_READ`, `BASIC_UPDATE`, `BASIC_DELETE`) and `User` (account type USER, no permissions) are default
  roles every project can assign. They can't be deleted, renamed or change account type, but what they grant and their description can
  be edited.
- **Built in.** `BASIC_READ`, `BASIC_UPDATE` and `BASIC_DELETE` (projects `ALL`) gate `/admin/**` on this service by request type
  (GET/HEAD read, POST/PUT/PATCH update, DELETE delete) and can't be changed or deleted.
- **Migration.** At startup old-format permissions (with a `key` field) are moved into that collection, keeping a copy in `permissions_old`, and
  roles linking `read`/`create`/`update`/`delete`/`modify` are rewritten to the `BASIC_*` names. Back up the database before the first start.
- **No role = legacy.** Accounts that predate roles keep their old access: ADMIN/STAFF get `BASIC_READ` and/or `BASIC_UPDATE` +
  `BASIC_DELETE` from their stored READ/MODIFY/BOTH/NONE (none stored = both), a plain USER gets nothing.
- **Approval.** `POST /auth/admin-request` (`X-Customer`; `{username, email, password}`) creates an ADMIN with status `PENDING`; it
  can't sign in (login, refresh, `/auth/verify`, `/admin/**`) until a superadmin approves it **by giving it a role**.
- **`POST /auth/verify`** returns `permissions` (the keys to check), `roleId`/`roleName`, and `permission` (the older
  READ/MODIFY/BOTH/NONE view: update or delete counts as modify). The JWT doesn't carry them, so a change applies on the next verify.
- `/admin/users` doesn't let a project admin set roles (creating ignores the body's `activeProfile`, updating can't change it).
  `SUPERADMIN` can only be created in the security tenant (register with `X-Provision-Secret`).

**API** (Bearer token of a SUPERADMIN in the security tenant). Paths with `/defaults/...` are the defaults; with
`/projects/{customer}/...` a project's own.

| | |
|---|---|
| Customers | `GET /customers`, `POST /customers` `{name, description?, session?}` (name: 2-23 lowercase letters, numbers or dashes; authentication starts off), `PATCH /customers/{customer}` `{description?, session?}` (session in hours, 1-720, default 12), `PATCH /customers/{customer}/enabled` `{enabled}`. Stored in the security tenant's `customers` collection; those in `CUSTOMERS` are added at startup with authentication on |
| Users | `GET /projects/{customer}/users` (`role=ADMIN\|USER`, `status`, `q`, `page`, `size`), `GET /users` (all projects, or `customer`), `POST /projects/{customer}/users` `{username, email, password, roleId, firstname?, lastname?}`, `PATCH .../users/{username}/role` `{roleId}`, `PATCH .../users/{username}/approval` `{status, roleId}`, `PATCH .../users/{username}/active` |
| Permissions | `GET /permissions` (`customer`: omit = all, `*` = open to all projects, a project = what its roles may use; `project`: only those naming that project, not the `ALL` ones; `q`, `page`, `size`), `POST /permissions` `{name, description?, projects?}`, `PATCH /permissions/{id}` (`{name?, description?, projects?}`; renaming updates every role that links it), `DELETE /permissions/{id}` (refused while a role links it) |
| Roles | `POST /defaults/roles`, `POST /projects/{customer}/roles` (`{name, description?, permissionKeys}`), `GET /roles` (same filters), `PATCH .../roles/{id}` (any field), `DELETE .../roles/{id}` (refused while users hold it) |
| Other | `GET /approvals`, `GET /audit` |

Switching a project off (`enabled: false`) makes its sign-in, sign-up, refresh, `/auth/verify`, `/auth/me`, service lookups and
`/admin/**` answer 403 (an invalid-token 401 for verify); this API still works on it. Access tokens that a backend verifies locally
keep working until they expire.

First superadmin: add `security` to `CUSTOMERS`, then `POST /auth/register` with `X-Customer: security`, `X-Provision-Secret`, and
`"activeProfile":"SUPERADMIN"`. Decisions are recorded in `audit_log` in the security tenant's database.

### Password reset by email

`POST /auth/forgot-password` (`X-Customer: security`, `{"email"}`) emails a link to the dashboard's reset page, which calls
`POST /auth/reset-password` `{token, newPassword}`. The link works once, expires after `JWT_RESET_EXPIRES_IN_SECONDS` (15 min),
and a reset ends the account's cookie sessions (access tokens already issued last until they expire). The new password needs
8+ characters, and at most one email per account per minute is sent (per instance). A project listed in
`PROJECT_RESET_URLS` is emailed the same way, with a link to its own reset page. Other tenants still get the
`RESET_PASSWORD` Kafka event. Reset tokens are refused as login tokens by this service, and `PATCH /auth/user/{username}`
on the security tenant needs `X-Provision-Secret`.

| env | |
|---|---|
| `SMTP_HOST`, `SMTP_PORT` | mail server (port default 587). No host = no email, with a warning in the log |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | mail login (an app password for Gmail) |
| `SMTP_AUTH`, `SMTP_STARTTLS` | both default `true` |
| `MAIL_FROM` | sender; defaults to `SMTP_USERNAME` |
| `PROJECT_RESET_URLS` | `customer=reset-page` pairs, comma separated, e.g. `travelbesty=https://travelbesty.store/reset-password`. Default empty |
| `SECURITY_RESET_URL` | the dashboard's reset page, default `http://localhost:5174/reset-password`. Set it in every deployment |

## Events (Kafka)

Topic `authentication-service-event`, `{ type, payload }` envelope — `NEW_USER` on register,
`RESET_PASSWORD` on forgot-password, matching v1/v2 so `notification-service` consumes them
unchanged. Set `KAFKA_ENABLED=false` to no-op publishing (e.g. for local dev without a broker).

## Commands

```bash
mvn compile
mvn test              # Testcontainers integration tests (needs Docker, Kafka disabled for the run)
mvn spring-boot:run    # dev server on :9082
```

## Configuration (env vars)

| Var | Default |
|---|---|
| `PORT` | 9082 |
| `CUSTOMERS` | `dearlavion` — comma-separated tenant allowlist |
| `PROVISION_SECRET` | *(empty)* — operator-generated (`openssl rand -hex 32`); required via `X-Provision-Secret` to assign `ADMIN`/`STAFF` |
| `MONGODB_URI` | `mongodb://localhost:27017/authentication-service` — base connection; per-tenant databases are `authentication-<customer>` |
| `JWT_SECRET` | the v1/v2 base64 key — interoperates out of the box; override per environment (the default is in public source) |
| `JWT_EXPIRES_IN_SECONDS` / `JWT_RESET_EXPIRES_IN_SECONDS` | 86400 (24h) / 900 (15m) |
| `KAFKA_ENABLED` / `KAFKA_BROKERS` / `KAFKA_CLIENT_ID` | true / `localhost:29092` / `dearlavion-spring-authentication-service-v3` |
| `GOOGLE_ENABLED` / `GOOGLE_CLIENT_ID` | true / *(empty)* |
| `SERVICE_KEY` | *(empty)* — shared secret for `/auth/internal/*` and `/auth/user/{username}`; generate with `openssl rand -hex 32` |
| `SESSION_ACCESS_TTL_SECONDS` / `SESSION_REFRESH_TTL_DAYS` | 900 (15m) / 14. The refresh TTL now applies to superadmins only: a customer's sessions, and its `/auth/login` tokens, last its own `session` hours |
| `SESSION_COOKIE_NAME` / `SESSION_COOKIE_PATH` / `SESSION_COOKIE_SECURE` | `dl_refresh` / `/auth` / `false`; the path must be the one the browser sees (e.g. `/api/v1/auth` behind a proxy), and `SESSION_COOKIE_SECURE=true` over https |
| `SECURITY_TENANT` | `security` — tenant holding SUPERADMIN accounts; must also be listed in `CUSTOMERS` |
| `FRONTEND_ORIGINS` | *(empty)* — extra CORS origins beyond the built-in dearlavion.site/localhost:4200/ngrok.pizza list |

Health at `/actuator/health` (matches v1's path), Swagger at `/swagger-ui/index.html`.

## Verification performed

7 Testcontainers integration tests: register/login/verify round trip, multi-tenant isolation (same
username under different customers resolves to different accounts and different passwords), unknown
customer rejection, provision-secret role gating, the admin-guard's exact 401 (no/bad token) vs 403
(wrong role) distinction, and soft-delete blocking login. Plus a live curl smoke test against a real
MongoDB instance.
