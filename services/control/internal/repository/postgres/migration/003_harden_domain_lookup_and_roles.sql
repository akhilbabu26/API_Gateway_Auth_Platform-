-- +goose Up
-- +goose StatementBegin
-- Idempotent forward migration to harden resolve_verified_domain_tenant and grant
-- least-privilege runtime DML permissions to apigateway_runtime on already-migrated databases.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'apigateway_runtime') THEN
        CREATE ROLE apigateway_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION public.resolve_verified_domain_tenant(p_hostname VARCHAR)
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT rd.tenant_id
    FROM public.route_domains AS rd
    WHERE rd.hostname = pg_catalog.lower(pg_catalog.btrim(p_hostname))
      AND rd.status = 'VERIFIED'
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION public.resolve_verified_domain_tenant(VARCHAR) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_verified_domain_tenant(VARCHAR) TO apigateway_runtime;

GRANT USAGE ON SCHEMA public TO apigateway_runtime;
GRANT SELECT ON TABLE public.tenants TO apigateway_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.upstreams,
    public.upstream_targets,
    public.routes,
    public.route_rate_limits,
    public.route_versions,
    public.route_domains,
    public.api_keys,
    public.route_audit_logs,
    public.tenant_config_versions,
    public.config_outbox
TO apigateway_runtime;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
SELECT 1;
-- +goose StatementEnd
