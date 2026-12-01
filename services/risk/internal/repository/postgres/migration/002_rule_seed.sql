-- +goose Up
-- +goose StatementBegin
-- Seed baseline risk rules for the Default Tenant (a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11)
INSERT INTO risk_rule_versions (rule_version_id, tenant_id, code, name, version, priority, weight, condition_json)
VALUES
    (
        'b1000001-0000-0000-0000-000000000001',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
        'EMULATOR_DETECTED',
        'Emulated Runtime Environment Indicator',
        1,
        10,
        45,
        '{"field":"is_emulator","operator":"eq","value":true}'::jsonb
    ),
    (
        'b1000001-0000-0000-0000-000000000002',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
        'ROOTED_DEVICE_DETECTED',
        'Rooted or Jailbroken Device Indicator',
        1,
        20,
        35,
        '{"field":"is_rooted","operator":"eq","value":true}'::jsonb
    ),
    (
        'b1000001-0000-0000-0000-000000000003',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
        'NEW_DEVICE_RECENT',
        'Recently Registered Device (< 15 min)',
        1,
        30,
        20,
        '{"field":"device_age_minutes","operator":"lte","value":15}'::jsonb
    ),
    (
        'b1000001-0000-0000-0000-000000000004',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
        'HIGH_VELOCITY_TELEMETRY',
        'High Telemetry Event Velocity (>= 30/hr)',
        1,
        40,
        30,
        '{"field":"telemetry_count_1h","operator":"gte","value":30}'::jsonb
    )
ON CONFLICT (tenant_id, code, version) DO NOTHING;

INSERT INTO risk_rule_publications (tenant_id, code, active_rule_version_id, is_enabled)
VALUES
    ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', 'EMULATOR_DETECTED', 'b1000001-0000-0000-0000-000000000001', TRUE),
    ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', 'ROOTED_DEVICE_DETECTED', 'b1000001-0000-0000-0000-000000000002', TRUE),
    ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', 'NEW_DEVICE_RECENT', 'b1000001-0000-0000-0000-000000000003', TRUE),
    ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', 'HIGH_VELOCITY_TELEMETRY', 'b1000001-0000-0000-0000-000000000004', TRUE)
ON CONFLICT (tenant_id, code) DO NOTHING;

-- Seed default tenant-wide threshold policy (*, *)
INSERT INTO risk_policy_versions (policy_version_id, tenant_id, http_method, route_pattern, version, priority, challenge_threshold, block_threshold)
VALUES (
    'c1000001-0000-0000-0000-000000000001',
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    '*',
    '*',
    1,
    1000,
    40,
    70
)
ON CONFLICT (tenant_id, http_method, route_pattern, version) DO NOTHING;

INSERT INTO risk_policy_publications (tenant_id, http_method, route_pattern, active_policy_version_id, is_enabled)
VALUES (
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    '*',
    '*',
    'c1000001-0000-0000-0000-000000000001',
    TRUE
)
ON CONFLICT (tenant_id, http_method, route_pattern) DO NOTHING;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DELETE FROM risk_policy_publications WHERE tenant_id = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11';
DELETE FROM risk_policy_versions WHERE tenant_id = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11';
DELETE FROM risk_rule_publications WHERE tenant_id = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11';
DELETE FROM risk_rule_versions WHERE tenant_id = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11';
-- +goose StatementEnd
