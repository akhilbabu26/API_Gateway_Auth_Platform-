-- +goose Up
-- +goose StatementBegin
CREATE TABLE projects (
    project_id UUID PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    description VARCHAR(2000) NOT NULL DEFAULT '',
    owner_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ,
    CONSTRAINT ck_projects_name_nonempty CHECK (length(btrim(name)) > 0)
);

CREATE INDEX idx_projects_owner_id ON projects(owner_id) WHERE deleted_at IS NULL;

CREATE TABLE project_memberships (
    membership_id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role VARCHAR(20) NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'DEVELOPER', 'VIEWER')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_project_memberships_project_user UNIQUE (project_id, user_id)
);

CREATE INDEX idx_project_memberships_project_id ON project_memberships(project_id);
CREATE INDEX idx_project_memberships_user_id ON project_memberships(user_id);

-- A project owner must always have a matching OWNER membership. The deferred
-- constraint permits project and membership creation in one transaction.
CREATE FUNCTION enforce_project_owner_membership() RETURNS trigger AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM project_memberships
        WHERE project_id = NEW.project_id AND user_id = NEW.owner_id AND role = 'OWNER'
    ) THEN
        RAISE EXCEPTION 'project owner must have an OWNER membership';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE CONSTRAINT TRIGGER projects_owner_membership
AFTER INSERT OR UPDATE OF owner_id ON projects
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION enforce_project_owner_membership();

CREATE FUNCTION enforce_membership_preserves_project_owner() RETURNS trigger AS $$
DECLARE
    target_project UUID;
BEGIN
    target_project := COALESCE(NEW.project_id, OLD.project_id);
    IF EXISTS (SELECT 1 FROM projects WHERE project_id = target_project AND deleted_at IS NULL)
       AND NOT EXISTS (
           SELECT 1 FROM projects p JOIN project_memberships m
             ON m.project_id = p.project_id AND m.user_id = p.owner_id AND m.role = 'OWNER'
           WHERE p.project_id = target_project
       ) THEN
        RAISE EXCEPTION 'project must retain its owner membership';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE CONSTRAINT TRIGGER memberships_preserve_project_owner
AFTER UPDATE OR DELETE ON project_memberships
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION enforce_membership_preserves_project_owner();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS projects_owner_membership ON projects;
DROP TRIGGER IF EXISTS memberships_preserve_project_owner ON project_memberships;
DROP FUNCTION IF EXISTS enforce_membership_preserves_project_owner();
DROP FUNCTION IF EXISTS enforce_project_owner_membership();
DROP TABLE IF EXISTS project_memberships;
DROP TABLE IF EXISTS projects;
-- +goose StatementEnd
