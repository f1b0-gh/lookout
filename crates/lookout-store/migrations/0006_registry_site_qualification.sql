-- V1 bodies, analyst provenance and decisions remain immutable and readable.
-- V2 manager proposals also require exact qualification and human approval.
CREATE TABLE lookout.registry_site_qualification (
    tenant text NOT NULL, exception_id text NOT NULL, revision bigint NOT NULL,
    actor_id uuid NOT NULL REFERENCES lookout.actor,
    qualification jsonb NOT NULL CHECK(jsonb_typeof(qualification)='object'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant,exception_id,revision),
    FOREIGN KEY(tenant,exception_id,revision) REFERENCES lookout.registry_exception_revision
);
