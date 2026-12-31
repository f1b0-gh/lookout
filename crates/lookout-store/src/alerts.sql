-- The caller appends a fixed actor ID or issuer/subject predicate.
SELECT to_jsonb(ARRAY(
    SELECT jsonb_build_object(
        'id', a.id, 'team_id', a.team_id, 'title', a.title, 'source', a.source,
        'external_id', a.external_id, 'revision', a.revision,
        'observed_at', COALESCE(d.finding->'observed_at', to_jsonb(a.observed_at)),
        'context', a.context, 'detectr', d.finding,
        'cases', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'id', i.id, 'title', i.title, 'status', i.workflow_status,
                'revision', i.revision, 'created_at', i.created_at
            ) ORDER BY i.created_at, i.id)
            FROM lookout.investigation i
            WHERE i.alert_id = a.id AND i.team_id = a.team_id
        ), '[]'::jsonb)
    )
    FROM lookout.alert_reference a
    JOIN lookout.membership m ON m.team_id = a.team_id
    LEFT JOIN lookout.detectr_alert_overview d ON d.alert_id = a.id AND d.team_id = a.team_id
    WHERE m.actor_id = u.id AND m.active
    ORDER BY a.observed_at DESC, a.id LIMIT 200
))
FROM lookout.actor u WHERE u.active
