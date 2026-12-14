CREATE SCHEMA lookout;
REVOKE ALL ON SCHEMA lookout FROM PUBLIC;
CREATE TABLE lookout.schema_version(version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE lookout.actor (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), issuer text NOT NULL,
    subject text NOT NULL, display_name text NOT NULL, active boolean NOT NULL DEFAULT true,
    UNIQUE(issuer,subject)
);
CREATE TABLE lookout.team (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL);
CREATE TABLE lookout.membership (
    team_id uuid NOT NULL REFERENCES lookout.team, actor_id uuid NOT NULL REFERENCES lookout.actor,
    active boolean NOT NULL DEFAULT true, PRIMARY KEY(team_id,actor_id)
);
CREATE TABLE lookout.alert_reference (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), team_id uuid NOT NULL REFERENCES lookout.team,
    source text NOT NULL, external_id text NOT NULL, revision text NOT NULL, title text NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(source,external_id,revision,team_id), UNIQUE(id,team_id)
);
CREATE TABLE lookout.investigation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), team_id uuid NOT NULL REFERENCES lookout.team,
    alert_id uuid NOT NULL, title text NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 256),
    created_by uuid NOT NULL REFERENCES lookout.actor, created_at timestamptz NOT NULL DEFAULT now(),
    workflow_status text NOT NULL DEFAULT 'open' CHECK(workflow_status IN ('open','waiting','closed')),
    conclusion text NOT NULL DEFAULT 'unassessed', revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
    FOREIGN KEY(alert_id,team_id) REFERENCES lookout.alert_reference(id,team_id)
);
CREATE TABLE lookout.query_execution (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), investigation_id uuid NOT NULL REFERENCES lookout.investigation,
    actor_id uuid NOT NULL REFERENCES lookout.actor, sql text NOT NULL,
    source jsonb NOT NULL CHECK(jsonb_typeof(source)='object'),
    policy jsonb NOT NULL CHECK(jsonb_typeof(policy)='object'),
    scope jsonb NOT NULL CHECK(jsonb_typeof(scope)='object'),
    rows jsonb NOT NULL CHECK(jsonb_typeof(rows)='array'),
    digest text NOT NULL, completion text NOT NULL CHECK(completion='confirmed'),
    recorded_at timestamptz NOT NULL DEFAULT now(), UNIQUE(id,investigation_id,actor_id)
);
CREATE TABLE lookout.evidence (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), investigation_id uuid NOT NULL REFERENCES lookout.investigation,
    query_id uuid NOT NULL, actor_id uuid NOT NULL REFERENCES lookout.actor,
    label text NOT NULL CHECK(length(trim(label)) BETWEEN 1 AND 256),
    rows jsonb NOT NULL CHECK(jsonb_typeof(rows)='array' AND jsonb_array_length(rows)>0),
    digest text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY(query_id,investigation_id,actor_id) REFERENCES lookout.query_execution(id,investigation_id,actor_id),
    UNIQUE(id,investigation_id)
);
CREATE TABLE lookout.note (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), investigation_id uuid NOT NULL REFERENCES lookout.investigation,
    evidence_id uuid NOT NULL, actor_id uuid NOT NULL REFERENCES lookout.actor,
    body text NOT NULL CHECK(length(trim(body)) BETWEEN 1 AND 8192),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY(evidence_id,investigation_id) REFERENCES lookout.evidence(id,investigation_id)
);
CREATE TABLE lookout.activity (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    investigation_id uuid NOT NULL REFERENCES lookout.investigation, actor_id uuid NOT NULL REFERENCES lookout.actor,
    kind text NOT NULL, detail jsonb NOT NULL, recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE lookout.operation (
    actor_id uuid NOT NULL REFERENCES lookout.actor, request_key text NOT NULL,
    request_digest text NOT NULL, result jsonb NOT NULL, recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(actor_id,request_key)
);
CREATE INDEX investigation_team_idx ON lookout.investigation(team_id,created_at,id);
CREATE INDEX evidence_case_idx ON lookout.evidence(investigation_id,recorded_at,id);
CREATE INDEX note_case_idx ON lookout.note(investigation_id,recorded_at,id);
CREATE INDEX activity_case_idx ON lookout.activity(investigation_id,id);
