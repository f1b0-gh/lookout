-- Each enrolled login releases verified source fields to the tenant's alert readers.
CREATE TABLE lookout.detectr_observation_publisher (
    tenant text NOT NULL REFERENCES lookout.registry_tenant(tenant),
    publisher name NOT NULL,
    PRIMARY KEY (tenant,publisher)
);

CREATE TABLE lookout.detectr_observation (
    tenant text NOT NULL,
    publication_id text NOT NULL,
    payload_sha256 bytea NOT NULL,
    facts jsonb NOT NULL,
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,publication_id),
    FOREIGN KEY (tenant,publication_id) REFERENCES lookout.detectr_finding(tenant,publication_id)
);

CREATE FUNCTION lookout.project_detectr_observation(delivery_tenant text, finding_id text, payload text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc jsonb;
    binding text[] := ARRAY['format','tenant','publication_id','receipt_sha256','source_event_id','observed_at'];
    required_keys text[] := binding || ARRAY['kind','source_sha256'];
    allowed_keys text[] := required_keys || ARRAY['caller_image','target_image','granted_access','event_record_id','analytic_confidence'];
    confidence jsonb;
    record_id text;
    body_hash bytea;
BEGIN
    PERFORM 1 FROM lookout.detectr_observation_publisher p
        WHERE p.tenant=delivery_tenant AND p.publisher=session_user FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Source publisher is not enrolled' USING ERRCODE='42501';
    END IF;
    IF payload IS NULL OR octet_length(payload) NOT BETWEEN 1 AND 4096
        OR NOT (payload IS JSON OBJECT WITH UNIQUE KEYS) THEN
        RAISE EXCEPTION 'Invalid source observation envelope' USING ERRCODE='22023';
    END IF;
    doc := payload::jsonb;
    IF doc - allowed_keys <> '{}'::jsonb
        OR EXISTS (SELECT FROM unnest(required_keys) k WHERE jsonb_typeof(doc->k) IS DISTINCT FROM 'string')
        OR doc->>'format' IS DISTINCT FROM 'lookout.source-observation/1'
        OR doc->>'kind' IS DISTINCT FROM 'windows.sysmon.10'
        OR doc->>'publication_id' IS DISTINCT FROM finding_id
        OR doc->>'tenant' IS DISTINCT FROM delivery_tenant
        OR (doc->>'source_sha256') !~ '^[0-9a-f]{64}$'
        OR EXISTS (SELECT FROM unnest(ARRAY['caller_image','target_image']) k
            WHERE doc ? k AND NOT lookout.detectr_text(doc->k,512))
        OR (doc ? 'granted_access' AND (NOT lookout.detectr_text(doc->'granted_access',10)
            OR (doc->>'granted_access') !~ '^0x[0-9A-Fa-f]{1,8}$')) THEN
        RAISE EXCEPTION 'Invalid source observation fields' USING ERRCODE='22023';
    END IF;
    -- EventRecordID is an XML unsignedLong. Keep its decimal digits intact for JSON readers.
    record_id := doc->>'event_record_id';
    IF doc ? 'event_record_id' AND (jsonb_typeof(doc->'event_record_id') <> 'string'
        OR record_id !~ '^(0|[1-9][0-9]{0,19})$'
        OR (length(record_id)=20 AND record_id COLLATE "C" > '18446744073709551615')) THEN
        RAISE EXCEPTION 'Invalid Sysmon event record id' USING ERRCODE='22023';
    END IF;
    confidence := doc->'analytic_confidence';
    IF doc ? 'analytic_confidence' AND (jsonb_typeof(confidence) <> 'object'
        OR NOT lookout.detectr_text(confidence->'value',128) OR NOT lookout.detectr_text(confidence->'scale',128)
        OR confidence - ARRAY['value','scale'] <> '{}'::jsonb) THEN
        RAISE EXCEPTION 'Invalid source analytic confidence' USING ERRCODE='22023';
    END IF;

    PERFORM 1 FROM lookout.detectr_finding f JOIN lookout.registry_tenant t USING (tenant,team_id)
        WHERE t.active AND f.tenant=delivery_tenant AND f.publication_id=finding_id
        AND f.receipt_sha256=doc->>'receipt_sha256' AND f.source_event_id=doc->>'source_event_id'
        AND f.observed_at=doc->>'observed_at' FOR SHARE OF t;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'No active matching finding' USING ERRCODE='23503';
    END IF;
    body_hash := sha256(convert_to(payload,'UTF8'));
    INSERT INTO lookout.detectr_observation(tenant,publication_id,payload_sha256,facts)
        VALUES (delivery_tenant,finding_id,body_hash,doc - binding) ON CONFLICT DO NOTHING;
    IF NOT FOUND AND NOT EXISTS (SELECT FROM lookout.detectr_observation o WHERE
        o.tenant=delivery_tenant AND o.publication_id=finding_id AND o.payload_sha256=body_hash) THEN
        RAISE EXCEPTION 'Conflicting source observation' USING ERRCODE='23505';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION lookout.project_detectr_observation(text,text,text) FROM PUBLIC;

-- Keep the granted view and the existing finding shape until a source observation is visible.
CREATE OR REPLACE VIEW lookout.detectr_alert_overview AS
SELECT f.alert_id,f.team_id,jsonb_build_object('tenant',f.tenant,'publication_id',f.publication_id,
    'candidate_id',f.candidate_id,'receipt_sha256',f.receipt_sha256,'rule_id',f.rule_id,
    'source_event_id',f.source_event_id,'observed_at',f.observed_at,'advice',r.items,'advice_has_more',r.has_more)
    || CASE WHEN o.publication_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('observation',
        o.facts || jsonb_build_object('available_at',to_char(o.available_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))) END AS finding
FROM lookout.detectr_finding f
LEFT JOIN lookout.registry_tenant t ON t.tenant=f.tenant AND t.team_id=f.team_id AND t.active
LEFT JOIN lookout.detectr_observation o ON o.tenant=t.tenant AND o.publication_id=f.publication_id
CROSS JOIN LATERAL (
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
