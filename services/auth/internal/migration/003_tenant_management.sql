-- +goose Up
-- +goose StatementBegin
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS slug VARCHAR(63);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS owner_id UUID;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Preserve the seeded tenant and any existing tenants when assigning unique slugs.
UPDATE tenants
SET slug = 'tenant-' || replace(tenant_id::text, '-', '')
WHERE slug IS NULL OR btrim(slug) = '';
ALTER TABLE tenants ALTER COLUMN slug SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenants_slug ON tenants (slug);
CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants (status);

-- Composite keys allow PostgreSQL itself to reject cross-tenant role assignments.
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_tenant_user ON users (tenant_id, user_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_tenant_role ON roles (tenant_id, role_id);
ALTER TABLE user_roles ADD COLUMN IF NOT EXISTS tenant_id UUID;
UPDATE user_roles ur
SET tenant_id = u.tenant_id
FROM users u
WHERE ur.user_id = u.user_id AND ur.tenant_id IS NULL;
ALTER TABLE user_roles ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS user_roles_user_id_fkey;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS user_roles_role_id_fkey;
ALTER TABLE user_roles ADD CONSTRAINT fk_user_roles_user_tenant
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, user_id) ON DELETE CASCADE;
ALTER TABLE user_roles ADD CONSTRAINT fk_user_roles_role_tenant
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, role_id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_user_roles_tenant_user ON user_roles (tenant_id, user_id);

ALTER TABLE tenants ADD CONSTRAINT fk_tenants_owner_tenant
    FOREIGN KEY (tenant_id, owner_id) REFERENCES users (tenant_id, user_id) ON DELETE SET NULL (owner_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE tenants DROP CONSTRAINT IF EXISTS fk_tenants_owner_tenant;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS fk_user_roles_role_tenant;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS fk_user_roles_user_tenant;
ALTER TABLE user_roles DROP COLUMN IF EXISTS tenant_id;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE;
DROP INDEX IF EXISTS idx_user_roles_tenant_user;
DROP INDEX IF EXISTS uq_roles_tenant_role;
DROP INDEX IF EXISTS uq_users_tenant_user;
DROP INDEX IF EXISTS idx_tenants_status;
DROP INDEX IF EXISTS uq_tenants_slug;
ALTER TABLE tenants DROP COLUMN IF EXISTS updated_at;
ALTER TABLE tenants DROP COLUMN IF EXISTS owner_id;
ALTER TABLE tenants DROP COLUMN IF EXISTS slug;
-- +goose StatementEnd
