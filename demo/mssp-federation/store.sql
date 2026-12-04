-- The MSSP controller owns the reader credentials. It checks current reader,
-- resource and case authority before using them. An inlet can only publish.
BEGIN;
CREATE ROLE mssp_inlet NOLOGIN;
CREATE ROLE mssp_reader NOLOGIN;
CREATE SCHEMA mssp;
GRANT USAGE ON SCHEMA mssp TO mssp_inlet, mssp_reader;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE mssp.customer (
    tenant text PRIMARY KEY,
    inlet_role name NOT NULL UNIQUE,
    reader_role name NOT NULL UNIQUE,
    last_evidence_id bigint NOT NULL DEFAULT 0
);

-- A cursor belongs to one versioned projection, source, rule and event window.
CREATE TABLE mssp.window_cursor (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant text NOT NULL REFERENCES mssp.customer,
    source text NOT NULL,
    projection text NOT NULL,
    rule text NOT NULL,
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL CHECK (window_start < window_end),
    revision bigint,
    UNIQUE (tenant, source, projection, rule, window_start, window_end)
);
CREATE TABLE mssp.publication (
    cursor_id bigint NOT NULL REFERENCES mssp.window_cursor,
    revision bigint NOT NULL CHECK (revision > 0),
    body jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (cursor_id, revision)
);
ALTER TABLE mssp.window_cursor ADD FOREIGN KEY (id, revision)
    REFERENCES mssp.publication (cursor_id, revision);

CREATE TABLE mssp.alert_revision (
    tenant text NOT NULL REFERENCES mssp.customer,
    source text NOT NULL,
    alert_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    body jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant, source, alert_id, revision)
);

CREATE TABLE mssp.case_reference (
    tenant text NOT NULL REFERENCES mssp.customer,
    evidence_id bigint NOT NULL,
    body jsonb NOT NULL,
    case_activity_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant, evidence_id)
);
CREATE UNIQUE INDEX case_attachment_identity ON mssp.case_reference
    (tenant, (body->>'case_id'), (body->>'source'), (body->>'execution_ref'), (body->>'event_ref'));

CREATE FUNCTION mssp.validate_metadata(body jsonb, required_text text[], other_keys text[])
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    k text;
BEGIN
    IF jsonb_typeof(body) IS DISTINCT FROM 'object'
        OR NOT body ?& required_text
        OR body - (required_text || other_keys) <> '{}'::jsonb THEN
        RAISE EXCEPTION 'invalid metadata fields' USING ERRCODE = '22023';
    END IF;
    FOREACH k IN ARRAY required_text LOOP
        IF jsonb_typeof(body->k) <> 'string' OR length(trim(body->>k)) NOT BETWEEN 1 AND 4096 THEN
            RAISE EXCEPTION 'invalid metadata value for %', k USING ERRCODE = '22023';
        END IF;
    END LOOP;
    IF body->>'window_start' !~ 'T.*(Z|[+-][0-9]{2}:[0-9]{2})$'
       OR body->>'window_end' !~ 'T.*(Z|[+-][0-9]{2}:[0-9]{2})$'
       OR (body->>'window_start')::timestamptz >= (body->>'window_end')::timestamptz THEN
        RAISE EXCEPTION 'invalid event window' USING ERRCODE = '22023';
    END IF;
END;
$$;

CREATE FUNCTION mssp.apply_batch(batch jsonb) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    sender text;
    position mssp.window_cursor%ROWTYPE;
    incoming_rev bigint;
    previous jsonb;
    fields text[] := ARRAY['tenant','source','projection','rule','policy','coverage','window_start','window_end'];
BEGIN
    SELECT tenant INTO STRICT sender FROM mssp.customer WHERE inlet_role = session_user;
    IF sender IS DISTINCT FROM batch->>'tenant' THEN
        RAISE EXCEPTION 'authenticated inlet differs from claimed customer' USING ERRCODE = '42501';
    END IF;
    IF batch ? 'source_ref' THEN
        fields := array_append(fields, 'source_ref');
    END IF;
    PERFORM mssp.validate_metadata(batch, fields, ARRAY['revision','count']);
    IF NOT batch ?& ARRAY['revision','count'] OR jsonb_typeof(batch->'revision') <> 'number'
       OR jsonb_typeof(batch->'count') <> 'number' OR (batch->>'revision') !~ '^[1-9][0-9]*$'
       OR (batch->>'count') !~ '^(0|[1-9][0-9]*)$' THEN
        RAISE EXCEPTION 'invalid revision or count' USING ERRCODE = '22023';
    END IF;
    incoming_rev := (batch->>'revision')::bigint;
    PERFORM (batch->>'count')::bigint;

    INSERT INTO mssp.window_cursor (tenant, source, projection, rule, window_start, window_end)
        VALUES (sender, batch->>'source', batch->>'projection', batch->>'rule',
                (batch->>'window_start')::timestamptz, (batch->>'window_end')::timestamptz)
        ON CONFLICT DO NOTHING;
    SELECT * INTO STRICT position FROM mssp.window_cursor
        WHERE tenant = sender AND source = batch->>'source' AND projection = batch->>'projection'
          AND rule = batch->>'rule' AND window_start = (batch->>'window_start')::timestamptz
          AND window_end = (batch->>'window_end')::timestamptz FOR UPDATE;
    SELECT body INTO previous FROM mssp.publication WHERE cursor_id = position.id AND revision = incoming_rev;
    IF FOUND AND previous <> batch THEN
        RAISE EXCEPTION 'conflicting content for an accepted revision' USING ERRCODE = '22023';
    END IF;
    IF incoming_rev < position.revision THEN RETURN 'stale'; END IF;
    IF incoming_rev = position.revision THEN RETURN 'duplicate'; END IF;
    INSERT INTO mssp.publication (cursor_id, revision, body) VALUES (position.id, incoming_rev, batch);
    UPDATE mssp.window_cursor SET revision = incoming_rev WHERE id = position.id;
    RETURN 'applied';
END;
$$;

CREATE FUNCTION mssp.summaries() RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(jsonb_agg(p.body || jsonb_build_object('cursor', c.revision, 'received_at', p.received_at)
                          ORDER BY c.window_start, c.source, c.projection, c.rule, c.window_end), '[]'::jsonb)
    FROM mssp.customer t JOIN mssp.window_cursor c USING (tenant)
    JOIN mssp.publication p ON (p.cursor_id, p.revision) = (c.id, c.revision)
    WHERE t.reader_role = session_user;
$$;

CREATE FUNCTION mssp.publish_alert(alert jsonb) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    sender text;
    incoming_rev bigint;
    prior jsonb;
    latest bigint;
BEGIN
    -- Serialize simultaneous publications for this customer, including first delivery.
    SELECT tenant INTO STRICT sender FROM mssp.customer WHERE inlet_role = session_user FOR UPDATE;
    IF sender IS DISTINCT FROM alert->>'tenant' THEN
        RAISE EXCEPTION 'authenticated inlet differs from claimed customer' USING ERRCODE = '42501';
    END IF;
    PERFORM mssp.validate_metadata(alert, ARRAY['tenant','source','alert_id','rule','policy',
        'projection','window_start','window_end','coverage'], ARRAY['revision']);
    IF jsonb_typeof(alert->'revision') IS DISTINCT FROM 'number'
       OR (alert->>'revision') !~ '^[1-9][0-9]*$' THEN
        RAISE EXCEPTION 'invalid alert revision' USING ERRCODE = '22023';
    END IF;
    incoming_rev := (alert->>'revision')::bigint;
    SELECT a.body INTO prior FROM mssp.alert_revision a
        WHERE a.tenant = sender AND a.source = alert->>'source' AND a.alert_id = alert->>'alert_id'
          AND a.revision = incoming_rev;
    IF FOUND AND prior <> alert THEN
        RAISE EXCEPTION 'conflicting content for an accepted alert revision' USING ERRCODE = '22023';
    END IF;
    SELECT max(a.revision) INTO latest FROM mssp.alert_revision a
        WHERE a.tenant = sender AND a.source = alert->>'source' AND a.alert_id = alert->>'alert_id';
    IF incoming_rev < latest THEN RETURN 'stale'; END IF;
    IF incoming_rev = latest THEN RETURN 'duplicate'; END IF;
    INSERT INTO mssp.alert_revision (tenant, source, alert_id, revision, body)
        VALUES (sender, alert->>'source', alert->>'alert_id', incoming_rev, alert);
    RETURN 'applied';
END;
$$;

CREATE FUNCTION mssp.alerts() RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(jsonb_agg(latest.body ORDER BY latest.source, latest.alert_id), '[]'::jsonb)
    FROM (
        SELECT DISTINCT ON (a.source, a.alert_id) a.source, a.alert_id, a.body
        FROM mssp.customer c JOIN mssp.alert_revision a USING (tenant)
        WHERE c.reader_role = session_user
        ORDER BY a.source, a.alert_id, a.revision DESC
    ) latest;
$$;

CREATE FUNCTION mssp.attach_reference(ref jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    enrolled mssp.customer%ROWTYPE;
    previous mssp.case_reference%ROWTYPE;
    new_id bigint;
BEGIN
    SELECT * INTO STRICT enrolled FROM mssp.customer WHERE reader_role = session_user FOR UPDATE;
    IF enrolled.tenant IS DISTINCT FROM ref->>'tenant' THEN
        RAISE EXCEPTION 'case writer is outside this customer' USING ERRCODE = '42501';
    END IF;
    PERFORM mssp.validate_metadata(ref, ARRAY['tenant','case_id','actor','execution_ref','policy',
        'window_start','window_end','coverage','source','event_ref'], ARRAY[]::text[]);
    SELECT * INTO previous FROM mssp.case_reference WHERE tenant = enrolled.tenant
        AND body->>'case_id' = ref->>'case_id' AND body->>'source' = ref->>'source'
        AND body->>'execution_ref' = ref->>'execution_ref' AND body->>'event_ref' = ref->>'event_ref';
    IF FOUND THEN
        IF previous.body <> ref THEN
            RAISE EXCEPTION 'conflicting reference metadata' USING ERRCODE = '22023';
        END IF;
        RETURN previous.evidence_id;
    END IF;
    UPDATE mssp.customer SET last_evidence_id = last_evidence_id + 1 WHERE tenant = enrolled.tenant
        RETURNING last_evidence_id INTO new_id;
    INSERT INTO mssp.case_reference (tenant, evidence_id, body) VALUES (enrolled.tenant, new_id, ref);
    RETURN new_id;
END;
$$;

CREATE FUNCTION mssp.case_evidence(target_case text, target_evidence bigint) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.body || jsonb_build_object('version', 1, 'evidence_id', r.evidence_id,
                                        'case_activity_at', r.case_activity_at)
    FROM mssp.customer c JOIN mssp.case_reference r USING (tenant)
    WHERE c.reader_role = session_user AND r.body->>'case_id' = target_case AND r.evidence_id = target_evidence;
$$;

GRANT EXECUTE ON FUNCTION mssp.apply_batch(jsonb), mssp.publish_alert(jsonb) TO mssp_inlet;
GRANT EXECUTE ON FUNCTION mssp.summaries(), mssp.alerts(), mssp.attach_reference(jsonb), mssp.case_evidence(text,bigint) TO mssp_reader;
COMMIT;
