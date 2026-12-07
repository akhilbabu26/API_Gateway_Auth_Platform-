-- +goose Up
-- +goose StatementBegin
-- 1. Relax tenant_id constraints on roles and user_roles to support global user-level roles
ALTER TABLE roles ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE user_roles ALTER COLUMN tenant_id DROP NOT NULL;

ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS fk_user_roles_user_tenant;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS fk_user_roles_role_tenant;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS user_roles_user_id_fkey;
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS user_roles_role_id_fkey;

ALTER TABLE user_roles ADD CONSTRAINT user_roles_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_role_id_fkey
    FOREIGN KEY (role_id) REFERENCES roles (role_id) ON DELETE CASCADE;

-- Enforce unique global role names when tenant_id IS NULL
CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_global_name
    ON roles (LOWER(name))
    WHERE tenant_id IS NULL;

-- 2. Idempotently seed the two default global roles (1 -> admin, 2 -> user)
INSERT INTO roles (role_id, tenant_id, name)
SELECT '00000000-0000-0000-0000-000000000001', NULL, 'admin'
WHERE NOT EXISTS (
    SELECT 1 FROM roles WHERE tenant_id IS NULL AND LOWER(name) = 'admin'
)
ON CONFLICT (role_id) DO NOTHING;

INSERT INTO roles (role_id, tenant_id, name)
SELECT '00000000-0000-0000-0000-000000000002', NULL, 'user'
WHERE NOT EXISTS (
    SELECT 1 FROM roles WHERE tenant_id IS NULL AND LOWER(name) = 'user'
)
ON CONFLICT (role_id) DO NOTHING;

-- 3. Preserve existing user records by ensuring any user without a role gets the default 'user' role
INSERT INTO user_roles (user_id, role_id)
SELECT u.user_id, r.role_id
FROM users u
CROSS JOIN roles r
WHERE r.tenant_id IS NULL
  AND LOWER(r.name) = 'user'
  AND NOT EXISTS (
      SELECT 1 FROM user_roles ur WHERE ur.user_id = u.user_id
  )
ON CONFLICT (user_id, role_id) DO NOTHING;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS uq_roles_global_name;
-- +goose StatementEnd
