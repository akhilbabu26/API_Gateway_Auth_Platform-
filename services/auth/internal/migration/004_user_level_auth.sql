-- +goose Up
-- +goose StatementBegin
-- 1. Add user name and default user-level role without disrupting existing rows
ALTER TABLE users ADD COLUMN IF NOT EXISTS name VARCHAR(100) NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(50) NOT NULL DEFAULT 'user';

-- 2. Remove mandatory tenant ownership from users and refresh_tokens
ALTER TABLE users ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE refresh_tokens ALTER COLUMN tenant_id DROP NOT NULL;

-- 3. Enforce unique user email addresses independently of tenants
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON users (LOWER(email));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS uq_users_email_lower;
ALTER TABLE users DROP COLUMN IF EXISTS role;
ALTER TABLE users DROP COLUMN IF EXISTS name;
-- +goose StatementEnd
