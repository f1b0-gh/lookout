-- Provision these bindings and grants through a dedicated administrator.
CREATE TABLE lookout.registry_tenant (
    tenant text PRIMARY KEY,
    team_id uuid NOT NULL REFERENCES lookout.team,
    active boolean NOT NULL DEFAULT true,
    generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
    UNIQUE (tenant,team_id)
);
CREATE TABLE lookout.registry_scope (
    tenant text NOT NULL REFERENCES lookout.registry_tenant,
    environment text NOT NULL,
    pipeline text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant,environment,pipeline)
);
CREATE TABLE lookout.registry_manager (
    tenant text NOT NULL,
    team_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant,actor_id),
    FOREIGN KEY (tenant,team_id) REFERENCES lookout.registry_tenant (tenant,team_id),
    FOREIGN KEY (team_id,actor_id) REFERENCES lookout.membership
);

CREATE TABLE lookout.registry_exception (
    tenant text NOT NULL REFERENCES lookout.registry_tenant,
    exception_id text NOT NULL,
    latest_revision bigint NOT NULL CHECK (latest_revision > 0),
    approved_revision bigint CHECK (approved_revision <= latest_revision),
    PRIMARY KEY (tenant,exception_id)
);
CREATE TABLE lookout.registry_exception_revision (
    tenant text NOT NULL,
    exception_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    actor_id uuid NOT NULL REFERENCES lookout.actor,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
    PRIMARY KEY (tenant,exception_id,revision),
    FOREIGN KEY (tenant,exception_id) REFERENCES lookout.registry_exception
);
ALTER TABLE lookout.registry_exception
    ADD FOREIGN KEY (tenant,exception_id,latest_revision)
        REFERENCES lookout.registry_exception_revision DEFERRABLE INITIALLY DEFERRED,
    ADD FOREIGN KEY (tenant,exception_id,approved_revision)
        REFERENCES lookout.registry_exception_revision;

CREATE TABLE lookout.registry_exception_decision (
    tenant text NOT NULL,
    exception_id text NOT NULL,
    revision bigint NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    actor_id uuid NOT NULL REFERENCES lookout.actor,
    decision text NOT NULL CHECK (decision IN ('approved','revoked')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,generation),
    UNIQUE (tenant,exception_id,revision,decision),
    FOREIGN KEY (tenant,exception_id,revision) REFERENCES lookout.registry_exception_revision
);

CREATE TABLE lookout.registry_package (
    package_id text PRIMARY KEY CHECK (package_id ~ '^[0-9a-f]{64}$'),
    tenant text NOT NULL,
    environment text NOT NULL,
    pipeline text NOT NULL,
    rule_commit text NOT NULL CHECK (rule_commit ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    registry_generation bigint NOT NULL CHECK (registry_generation >= 0),
    valid_from bigint NOT NULL CHECK (valid_from >= 0),
    valid_until bigint NOT NULL CHECK (valid_until > valid_from AND valid_until - valid_from <= 300),
    raw_bytes bytea NOT NULL CHECK (octet_length(raw_bytes) BETWEEN 1 AND 2097152),
    retained_by uuid NOT NULL REFERENCES lookout.actor,
    retained_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant,environment,pipeline,package_id),
    FOREIGN KEY (tenant,environment,pipeline) REFERENCES lookout.registry_scope
);
CREATE TABLE lookout.registry_deployment (
    tenant text NOT NULL,
    environment text NOT NULL,
    pipeline text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    package_id text NOT NULL,
    desired_by uuid NOT NULL REFERENCES lookout.actor,
    desired_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,environment,pipeline,generation),
    FOREIGN KEY (tenant,environment,pipeline,package_id)
        REFERENCES lookout.registry_package (tenant,environment,pipeline,package_id)
);
CREATE TABLE lookout.registry_acknowledgement (
    tenant text NOT NULL,
    environment text NOT NULL,
    pipeline text NOT NULL,
    generation bigint NOT NULL,
    actor_id uuid NOT NULL REFERENCES lookout.actor,
    acknowledged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,environment,pipeline,generation),
    FOREIGN KEY (tenant,environment,pipeline,generation) REFERENCES lookout.registry_deployment
);

CREATE TABLE lookout.registry_operation (
    tenant text NOT NULL REFERENCES lookout.registry_tenant,
    actor_id uuid NOT NULL REFERENCES lookout.actor,
    request_key text NOT NULL,
    request_digest text NOT NULL,
    result jsonb NOT NULL CHECK (jsonb_typeof(result) = 'object'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,actor_id,request_key)
);
