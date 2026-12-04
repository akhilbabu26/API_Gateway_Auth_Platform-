-- +goose Up
-- +goose StatementBegin
-- Ensure non-superuser, non-BYPASSRLS runtime role exists for least-privilege service connections.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'apigateway_runtime') THEN
        CREATE ROLE apigateway_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- Hardened SECURITY DEFINER helper allows verified hostname lookup without weakening RLS on public.route_domains.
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
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS public.resolve_verified_domain_tenant(VARCHAR);
-- +goose StatementEnd
