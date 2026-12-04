-- +goose Up
-- +goose StatementBegin
-- SECURITY DEFINER helper allows verified hostname lookup without disabling RLS on route_domains.
CREATE OR REPLACE FUNCTION resolve_verified_domain_tenant(p_hostname VARCHAR)
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT tenant_id
    FROM route_domains
    WHERE hostname = lower(btrim(p_hostname))
      AND status = 'VERIFIED'
    LIMIT 1;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS resolve_verified_domain_tenant(VARCHAR);
-- +goose StatementEnd
