CREATE TABLE lookout.question (
    id uuid PRIMARY KEY, investigation_id uuid NOT NULL REFERENCES lookout.investigation,
    objective text NOT NULL CHECK(octet_length(objective) BETWEEN 1 AND 4096),
    assignee_id uuid NOT NULL REFERENCES lookout.actor,
    status text NOT NULL CHECK(status IN ('to_verify','supported','contradicted','unknown')),
    revision bigint NOT NULL CHECK(revision > 0),
    updated_by uuid NOT NULL REFERENCES lookout.actor, updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(id,investigation_id)
);
CREATE TABLE lookout.question_evidence (
    question_id uuid NOT NULL, investigation_id uuid NOT NULL, evidence_id uuid NOT NULL,
    PRIMARY KEY(question_id,evidence_id),
    FOREIGN KEY(question_id,investigation_id) REFERENCES lookout.question(id,investigation_id),
    FOREIGN KEY(evidence_id,investigation_id) REFERENCES lookout.evidence(id,investigation_id)
);
CREATE TABLE lookout.question_revision (
    question_id uuid NOT NULL REFERENCES lookout.question, revision bigint NOT NULL,
    actor_id uuid NOT NULL REFERENCES lookout.actor, content jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(question_id,revision)
);
CREATE INDEX question_case_idx ON lookout.question(investigation_id,updated_at,id);
CREATE TABLE lookout.query_attempt (
    id uuid PRIMARY KEY, investigation_id uuid NOT NULL REFERENCES lookout.investigation,
    actor_id uuid NOT NULL REFERENCES lookout.actor, request_digest text NOT NULL,
    query_id uuid UNIQUE, started_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY(query_id,investigation_id,actor_id) REFERENCES lookout.query_execution(id,investigation_id,actor_id)
);
CREATE INDEX query_attempt_case_idx ON lookout.query_attempt(investigation_id,actor_id,started_at,id);
