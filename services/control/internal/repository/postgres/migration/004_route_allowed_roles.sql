-- +goose Up
-- +goose StatementBegin
ALTER TABLE routes
    ADD COLUMN IF NOT EXISTS allowed_roles TEXT[] NOT NULL DEFAULT '{}';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE routes
    DROP COLUMN IF EXISTS allowed_roles;
-- +goose StatementEnd
