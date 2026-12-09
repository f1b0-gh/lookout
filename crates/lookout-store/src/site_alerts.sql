SELECT jsonb_build_object(
    'id', d.alert_id,
    'team_id', d.team_id,
    'title', d.finding->>'rule_id',
    'source', 'Detectr',
    'external_id', d.finding->>'candidate_id',
    'revision', p.receipt_sha256,
    'observed_at', d.finding->>'observed_at',
    'detectr', jsonb_build_object(
        'tenant', $1::text, 'site', $2::text, 'publication_id', p.publication_id,
        'source_event_id', p.source_event_id, 'rule_id', d.finding->>'rule_id'
    ),
    'context', '{}'::jsonb,
    'cases', '[]'::jsonb
)
FROM jsonb_to_recordset($3::jsonb) AS p(publication_id text, receipt_sha256 text, source_event_id text)
JOIN lookout.detectr_alert_overview d ON d.finding->>'publication_id' = p.publication_id
    AND d.finding->>'receipt_sha256' = p.receipt_sha256 AND d.finding->>'source_event_id' = p.source_event_id
JOIN lookout.registry_tenant t ON t.tenant = $1 AND t.team_id = d.team_id AND t.active
WHERE d.finding->>'tenant' = $1
ORDER BY (d.finding->>'observed_at')::timestamptz DESC, d.alert_id
LIMIT 200
FOR SHARE OF t
