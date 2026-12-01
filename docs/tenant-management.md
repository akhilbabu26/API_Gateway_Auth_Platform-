# Tenant management

## Architecture

The auth service uses a shared PostgreSQL database and shared schema. Tenant-owned rows carry `tenant_id`, and tenant scoped lookups include that value. This fits the existing auth service and keeps operations simple for this project. Separate schemas or databases offer stronger operational separation, but add provisioning, migration, connection routing, and backup complexity. The shared schema requires careful tenant scoping; this service adds composite foreign keys for user-role assignments so PostgreSQL rejects cross-tenant role links.

## Registration

`POST /tenants/register` creates the tenant, its initial owner, an `admin` role, the owner role assignment, and the owner reference in one transaction. The owner password is stored as an Argon2id hash. The initial owner is active so the tenant is immediately manageable; subsequent users continue through the existing email verification flow. A duplicate slug or owner email returns `409` and the transaction rolls back.

```http
POST /tenants/register
Content-Type: application/json

{"name":"Acme, Inc.","slug":"acme","owner_email":"owner@acme.example","owner_password":"a-long-password"}
```

```json
{
  "tenant": {
    "tenant_id": "<uuid>",
    "name": "Acme, Inc.",
    "slug": "acme",
    "owner_id": "<uuid>",
    "status": "ACTIVE"
  },
  "owner": {"user_id":"<uuid>","email":"owner@acme.example","status":"ACTIVE"}
}
```

The endpoint intentionally does not return an access token. The owner signs in through the existing `/auth/login` flow using the newly returned tenant UUID in `X-Tenant-ID`.

## Schema and isolation

Migration `003_tenant_management.sql` adds unique tenant slugs, owner association, timestamps, and indexes. It also adds a `tenant_id` to `user_roles` and composite foreign keys `(tenant_id,user_id)` and `(tenant_id,role_id)`. Existing tenant/user/role rows are backfilled by their existing relationships. Tenant IDs remain present on users, roles, and refresh tokens. Resource repositories must include the authenticated tenant ID in every select, update, and delete predicate; unknown or foreign tenant resource IDs should return `404`.

Tenant identity for management APIs is derived from a validated bearer JWT's signed `tid` claim. The middleware verifies the token signature and requires an existing ACTIVE tenant before adding the tenant UUID and claims to request context. It ignores `X-Tenant-ID` for those APIs. The `/{id}` endpoints compare the URL ID with the authenticated tenant ID, and mutations require the `admin` role. No cross-tenant lookup is exposed by these endpoints.

## APIs

| Method and path | Access | Behavior |
|---|---|---|
| `POST /tenants/register` | Public | Create tenant and initial admin owner transactionally |
| `GET /tenants/me` | Active tenant JWT | Return caller's tenant profile |
| `GET /tenants/{id}` | Active tenant JWT | Return own profile; foreign IDs return `404` |
| `PATCH /tenants/{id}` | Tenant admin JWT | Update tenant name |
| `PATCH /tenants/{id}/status` | Tenant admin JWT | Set `ACTIVE` or `SUSPENDED` |

Example profile request:

```http
GET /tenants/me
Authorization: Bearer <access-token>
```

The API Gateway should validate the access JWT using the configured issuer/signing key and pass the original bearer token to the auth service. It must remove client supplied identity headers if it adds its own trusted context. For downstream service identity, the required tenant claim is `tid` (UUID); never accept an arbitrary client `X-Tenant-ID` as proof of identity. The auth JWT currently contains `sub` (user UUID), `tid` (tenant UUID), `email`, and `roles`.

## Lifecycle and integration notes

Suspended tenants cannot read or update tenant profiles or authenticate new users through the existing auth service's active-tenant check. An already-issued tenant admin access token may use only `PATCH /tenants/{id}/status` to reactivate its own tenant; all other tenant requests remain blocked. Once the token expires, a trusted platform operator must reactivate the tenant through an operational path. There is no public cross-tenant lifecycle API. Risk records and gateway configuration must adopt the same tenant UUID and include tenant predicates in their own repositories; this change does not modify those modules.

## Security considerations

- Passwords are hashed before persistence; the registration response omits password data.
- SQL uses parameterized arguments.
- Tenant registration is transactional.
- Tenant status is checked after JWT signature validation.
- Role assignment carries tenant identity and is protected by composite foreign keys.
- Auth signup/login still use `X-Tenant-ID` to select a tenant because these are pre-authentication operations. This header is a selector, not authorization: credentials are queried within the selected tenant, and a successful JWT receives the tenant claim from the matched database user.
- The current user/resource tables beyond auth are not in this repository. Their owners must add tenant-scoped query predicates and tests before those APIs are considered isolated.
