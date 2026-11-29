-- Provision human approval authority separately from automated registry managers.
CREATE TABLE lookout.registry_human_approver (
    tenant text NOT NULL, actor_id uuid NOT NULL, active boolean NOT NULL DEFAULT true,
    PRIMARY KEY(tenant,actor_id),
    FOREIGN KEY(tenant,actor_id) REFERENCES lookout.registry_manager
);
CREATE TABLE lookout.registry_analyst_proposal (
    tenant text NOT NULL, exception_id text NOT NULL, revision bigint NOT NULL,
    investigation_id uuid NOT NULL REFERENCES lookout.investigation,
    case_revision bigint NOT NULL CHECK(case_revision > 0),
    evidence_id uuid NOT NULL, actor_id uuid NOT NULL REFERENCES lookout.actor,
    disposition text NOT NULL CHECK(disposition IN ('false_positive','benign_positive')),
    reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 8192),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant,exception_id,revision),
    FOREIGN KEY(tenant,exception_id,revision) REFERENCES lookout.registry_exception_revision,
    FOREIGN KEY(evidence_id,investigation_id) REFERENCES lookout.evidence(id,investigation_id)
);
CREATE TABLE lookout.registry_proposal_test (
    tenant text NOT NULL, exception_id text NOT NULL, revision bigint NOT NULL,
    actor_id uuid NOT NULL REFERENCES lookout.actor,
    report jsonb NOT NULL CHECK(jsonb_typeof(report)='object'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant,exception_id,revision),
    FOREIGN KEY(tenant,exception_id,revision) REFERENCES lookout.registry_analyst_proposal
);
