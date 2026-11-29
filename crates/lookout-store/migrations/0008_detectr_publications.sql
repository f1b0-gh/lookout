CREATE TABLE lookout.detectr_finding (
    tenant text NOT NULL,
    publication_id text NOT NULL,
    candidate_id text NOT NULL,
    receipt_sha256 text NOT NULL,
    payload_sha256 bytea NOT NULL,
    team_id uuid NOT NULL,
    alert_id uuid NOT NULL UNIQUE,
    observed_at text NOT NULL,
    source_event_id text NOT NULL,
    rule_id text NOT NULL,
    PRIMARY KEY (tenant,publication_id),
    FOREIGN KEY (tenant,team_id) REFERENCES lookout.registry_tenant(tenant,team_id),
    FOREIGN KEY (alert_id,team_id) REFERENCES lookout.alert_reference(id,team_id)
);

CREATE TABLE lookout.detectr_advice (
    tenant text NOT NULL,
    publication_id text NOT NULL,
    base_publication_id text NOT NULL,
    result_sha256 text NOT NULL,
    profile_sha256 text NOT NULL,
    model_revision text NOT NULL,
    classes jsonb NOT NULL,
    payload_sha256 bytea NOT NULL,
    accepted_order bigint GENERATED ALWAYS AS IDENTITY,
    PRIMARY KEY (tenant,publication_id),
    FOREIGN KEY (tenant,base_publication_id) REFERENCES lookout.detectr_finding(tenant,publication_id)
);
CREATE INDEX detectr_advice_finding_idx ON lookout.detectr_advice(tenant,base_publication_id,accepted_order DESC);

-- The projector supplies a known kind and two validated hex strings.
-- The producer hashes the compact UTF-8 JSON tuple (no inter-element spaces).
CREATE FUNCTION lookout.detectr_publication_id(kind text, pin text, candidate text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
    SELECT encode(sha256(convert_to(format('["detectr.finding-publication/1","%s","%s","%s"]',
        kind,pin,candidate),'UTF8')),'hex')
$$;

CREATE FUNCTION lookout.detectr_text(value jsonb, byte_limit integer) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
    SELECT COALESCE(jsonb_typeof(value)='string' AND octet_length(value #>> '{}') BETWEEN 1 AND byte_limit
        AND (value #>> '{}') ~ '[^[:space:]]' AND (value #>> '{}') !~ '[[:cntrl:]]',false)
$$;

-- Only the configured Pipelinr delivery principal gets EXECUTE. Its transaction
-- has already retained and verified the exact payload in Pipelinr custody.
CREATE FUNCTION lookout.project_detectr(delivery_tenant text, delivery_id text, payload text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc jsonb;
    kind text;
    candidate text;
    receipt text;
    digest_keys text[] := ARRAY['publication_id','candidate_id','receipt_sha256'];
    required_keys text[] := ARRAY['format','tenant','kind','publication_id','candidate_id','receipt_sha256'];
    routed_team uuid;
    alert uuid;
    body_hash bytea;
    retained_hash bytea;
    event_doc jsonb;
    occurrence text;
    rule_name text;
    class_map jsonb;
BEGIN
    IF payload IS NULL OR octet_length(payload) NOT BETWEEN 1 AND 8192 THEN
        RAISE EXCEPTION 'Invalid Detectr publication size' USING ERRCODE='22023';
    END IF;
    IF NOT (payload IS JSON OBJECT WITH UNIQUE KEYS) THEN
        RAISE EXCEPTION 'Invalid Detectr publication JSON' USING ERRCODE='22023';
    END IF;
    doc := payload::jsonb;
    kind := doc->>'kind';
    candidate := doc->>'candidate_id';
    receipt := doc->>'receipt_sha256';
    IF kind='finding' THEN
        required_keys := required_keys || ARRAY['observed_at','source_event_id','event'];
    ELSIF kind='advice' THEN
        digest_keys := digest_keys || ARRAY['base_publication_id','result_sha256','profile_sha256'];
        required_keys := required_keys || ARRAY['base_publication_id','result_sha256','profile_sha256','model_revision','classes'];
    ELSE
        RAISE EXCEPTION 'Unknown Detectr publication kind' USING ERRCODE='22023';
    END IF;
    IF NOT (doc ?& required_keys) OR doc - required_keys <> '{}'::jsonb
        OR doc->'format' IS DISTINCT FROM '"detectr.finding-publication/1"'::jsonb
        OR delivery_tenant IS NULL OR NOT lookout.detectr_text(doc->'tenant',256)
        OR doc->>'tenant' IS DISTINCT FROM delivery_tenant
        OR doc->>'publication_id' IS DISTINCT FROM delivery_id
        OR EXISTS (SELECT FROM unnest(digest_keys) AS k
            WHERE jsonb_typeof(doc->k) IS DISTINCT FROM 'string' OR (doc->>k) !~ '^[0-9a-f]{64}$')
        OR delivery_id IS DISTINCT FROM lookout.detectr_publication_id(kind,
            CASE kind WHEN 'finding' THEN receipt ELSE doc->>'result_sha256' END,candidate) THEN
        RAISE EXCEPTION 'Invalid Detectr publication envelope or identity' USING ERRCODE='22023';
    END IF;
    SELECT team_id INTO routed_team FROM lookout.registry_tenant
        WHERE tenant=delivery_tenant AND active FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'No active Lookout tenant binding' USING ERRCODE='23503';
    END IF;

    -- Serialize duplicate deliveries before allocating a reference UUID. Hash
    -- collisions only serialize unrelated transactions; row keys decide equality.
    PERFORM pg_advisory_xact_lock(hashtextextended(delivery_id,824723));
    body_hash := sha256(convert_to(payload,'UTF8'));
    IF kind='finding' THEN
        SELECT payload_sha256 INTO retained_hash FROM lookout.detectr_finding
            WHERE tenant=delivery_tenant AND publication_id=delivery_id;
    ELSE
        SELECT payload_sha256 INTO retained_hash FROM lookout.detectr_advice
            WHERE tenant=delivery_tenant AND publication_id=delivery_id;
    END IF;
    IF retained_hash IS NOT NULL THEN
        IF retained_hash <> body_hash THEN
            RAISE EXCEPTION 'Detectr publication already has different bytes' USING ERRCODE='23505';
        END IF;
        RETURN;
    END IF;

    IF kind='finding' THEN
        event_doc := doc->'event';
        occurrence := doc->>'observed_at';
        rule_name := event_doc #>> '{rule,id}';
        IF event_doc #>> '{event,id}' IS DISTINCT FROM delivery_id
            OR jsonb_typeof(event_doc #> '{event,id}') IS DISTINCT FROM 'string'
            OR event_doc #>> '{event,kind}' IS DISTINCT FROM 'alert'
            OR event_doc #>> '{event,action}' IS DISTINCT FROM 'alert'
            OR event_doc #> '{event,category}' IS DISTINCT FROM '["intrusion_detection"]'::jsonb
            OR event_doc #>> '{event,dataset}' IS DISTINCT FROM 'detectr.matches'
            OR event_doc #>> '{ecspect,class}' IS DISTINCT FROM 'detection'
            OR event_doc #>> '{ecspect,activity}' IS DISTINCT FROM 'alert'
            OR NOT lookout.detectr_text(event_doc #> '{rule,id}',256)
            OR NOT lookout.detectr_text(doc->'source_event_id',256)
            OR NOT lookout.detectr_text(doc->'observed_at',64)
            OR occurrence !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?Z$'
            OR event_doc->>'@timestamp' IS DISTINCT FROM occurrence THEN
            RAISE EXCEPTION 'Invalid Detectr finding event' USING ERRCODE='22023';
        END IF;
        INSERT INTO lookout.alert_reference(team_id,source,external_id,revision,title,observed_at)
            VALUES (routed_team,'detectr:' || delivery_tenant,candidate,receipt,rule_name,occurrence::timestamptz)
            RETURNING id INTO alert;
        INSERT INTO lookout.detectr_finding(tenant,publication_id,candidate_id,receipt_sha256,
            payload_sha256,team_id,alert_id,observed_at,source_event_id,rule_id)
            VALUES (delivery_tenant,delivery_id,candidate,receipt,body_hash,routed_team,alert,
                occurrence,doc->>'source_event_id',rule_name);
    ELSE
        IF doc->>'base_publication_id' IS DISTINCT FROM lookout.detectr_publication_id('finding',receipt,candidate)
            OR NOT lookout.detectr_text(doc->'model_revision',256)
            OR jsonb_typeof(doc->'classes') IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'Invalid Detectr advice binding' USING ERRCODE='22023';
        END IF;
        IF NOT EXISTS (SELECT FROM lookout.detectr_finding WHERE tenant=delivery_tenant
                AND team_id=routed_team AND publication_id=doc->>'base_publication_id'
                AND receipt_sha256=receipt AND candidate_id=candidate) THEN
            RAISE EXCEPTION 'Detectr finding has not been projected' USING ERRCODE='23503';
        END IF;
        class_map := doc->'classes';
        IF (SELECT count(*) FROM jsonb_object_keys(class_map)) NOT BETWEEN 2 AND 16
            OR EXISTS (SELECT FROM jsonb_each(class_map) AS item
                WHERE NOT lookout.detectr_text(to_jsonb(item.key),64)
                OR jsonb_typeof(item.value) <> 'number' OR item.value NOT BETWEEN '0'::jsonb AND '1'::jsonb) THEN
            RAISE EXCEPTION 'Invalid Detectr class probabilities' USING ERRCODE='22023';
        END IF;
        -- The producer admits a 0.01 error in a row sum. Reordering up to
        -- sixteen f64 terms by class name can add sixteen machine epsilons.
        IF (SELECT abs(sum((value #>> '{}')::double precision) - 1.0) FROM jsonb_each(class_map))
                > (0.01::double precision + 16 * 2.220446049250313e-16::double precision) THEN
            RAISE EXCEPTION 'Detectr class probabilities do not sum to one' USING ERRCODE='22023';
        END IF;
        -- Preserve the producer's f64 range and bound the rendered number size.
        SELECT jsonb_object_agg(key,(value #>> '{}')::double precision) INTO class_map FROM jsonb_each(class_map);
        INSERT INTO lookout.detectr_advice(tenant,publication_id,base_publication_id,
            result_sha256,profile_sha256,model_revision,classes,payload_sha256)
            VALUES (delivery_tenant,delivery_id,doc->>'base_publication_id',doc->>'result_sha256',
                doc->>'profile_sha256',doc->>'model_revision',class_map,body_hash);
    END IF;
END
$$;
REVOKE ALL ON FUNCTION lookout.detectr_text(jsonb,integer), lookout.detectr_publication_id(text,text,text),
    lookout.project_detectr(text,text,text) FROM PUBLIC;

-- The reader joins by the visible alert and team. Retain the five newest index
-- entries so the fifth can signal truncation without counting the full history.
CREATE VIEW lookout.detectr_alert_overview AS
SELECT f.alert_id,f.team_id,jsonb_build_object('tenant',f.tenant,'publication_id',f.publication_id,
    'candidate_id',f.candidate_id,'receipt_sha256',f.receipt_sha256,'rule_id',f.rule_id,
    'source_event_id',f.source_event_id,'observed_at',f.observed_at,'advice',r.items,'advice_has_more',r.has_more) AS finding
FROM lookout.detectr_finding f CROSS JOIN LATERAL (
    SELECT COALESCE(jsonb_agg(jsonb_build_object('publication_id',a.publication_id,
        'result_sha256',a.result_sha256,'profile_sha256',a.profile_sha256,'model_revision',a.model_revision,
        'classes',a.classes) ORDER BY a.accepted_order DESC) FILTER (WHERE position <= 4),'[]'::jsonb) AS items,
        count(*) > 4 AS has_more
    FROM (
        SELECT recent.*,row_number() OVER (ORDER BY accepted_order DESC) AS position
        FROM (SELECT publication_id,result_sha256,profile_sha256,model_revision,classes,accepted_order
            FROM lookout.detectr_advice WHERE tenant=f.tenant AND base_publication_id=f.publication_id
            ORDER BY accepted_order DESC LIMIT 5) recent
    ) a
) r;
