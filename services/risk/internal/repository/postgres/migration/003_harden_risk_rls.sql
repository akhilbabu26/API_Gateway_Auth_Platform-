-- +goose Up
-- +goose StatementBegin
-- Idempotent forward migration to enforce FORCE ROW LEVEL SECURITY, WITH CHECK policies,
-- and least-privilege runtime role grants on already-migrated databases.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'apigateway_runtime') THEN
        CREATE ROLE apigateway_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

ALTER TABLE public.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.devices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_events FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_rule_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_rule_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_rule_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_rule_publications FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_policy_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_policy_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_policy_publications FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_assessments FORCE ROW LEVEL SECURITY;
ALTER TABLE public.assessment_triggered_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.assessment_triggered_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_decisions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON public.devices;
CREATE POLICY tenant_isolation ON public.devices
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.telemetry_events;
CREATE POLICY tenant_isolation ON public.telemetry_events
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.risk_rule_versions;
CREATE POLICY tenant_isolation ON public.risk_rule_versions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.risk_rule_publications;
CREATE POLICY tenant_isolation ON public.risk_rule_publications
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.risk_policy_versions;
CREATE POLICY tenant_isolation ON public.risk_policy_versions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.risk_policy_publications;
CREATE POLICY tenant_isolation ON public.risk_policy_publications
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.risk_assessments;
CREATE POLICY tenant_isolation ON public.risk_assessments
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.assessment_triggered_rules;
CREATE POLICY tenant_isolation ON public.assessment_triggered_rules
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation ON public.risk_decisions;
CREATE POLICY tenant_isolation ON public.risk_decisions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

GRANT USAGE ON SCHEMA public TO apigateway_runtime;
GRANT SELECT ON TABLE public.tenants TO apigateway_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.devices,
    public.telemetry_events,
    public.risk_rule_versions,
    public.risk_rule_publications,
    public.risk_policy_versions,
    public.risk_policy_publications,
    public.risk_assessments,
    public.assessment_triggered_rules,
    public.risk_decisions
TO apigateway_runtime;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Forward hardening migration; Down intentionally retains RLS protections.
SELECT 1;
-- +goose StatementEnd
