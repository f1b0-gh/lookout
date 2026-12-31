-- The caller holds the case and membership locks. Fetch the bounded sections
-- from one snapshot. The extra row in each paged section signals truncation.
SELECT jsonb_build_object(
    'id', i.id, 'title', i.title, 'team_id', i.team_id, 'revision', i.revision,
    'status', i.workflow_status, 'conclusion', i.conclusion,
    'alert', jsonb_build_object(
        'id', ar.id, 'title', ar.title, 'source', ar.source,
        'external_id', ar.external_id, 'revision', ar.revision,
        'context', ar.context, 'detectr', d.finding
    ),
    'recent_evidence', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'id', e.id, 'actor_id', e.actor_id, 'actor_name', u.display_name,
            'recorded_at', e.recorded_at
        ) ORDER BY e.recorded_at DESC, e.id DESC)
        FROM (
            SELECT id, actor_id, recorded_at FROM lookout.evidence
            WHERE investigation_id = i.id ORDER BY recorded_at DESC, id DESC LIMIT 21
        ) e
        JOIN lookout.actor u ON u.id = e.actor_id
    ), '[]'::jsonb),
    'recent_activity', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'id', a.id, 'actor_id', a.actor_id, 'actor_name', u.display_name,
            'kind', a.kind, 'recorded_at', a.recorded_at
        ) ORDER BY a.id DESC)
        FROM (
            SELECT id, actor_id, kind, recorded_at FROM lookout.activity
            WHERE investigation_id = i.id ORDER BY id DESC LIMIT 21
        ) a
        JOIN lookout.actor u ON u.id = a.actor_id
    ), '[]'::jsonb),
    'questions', COALESCE((
        SELECT jsonb_agg(item ORDER BY updated_at DESC, id) FROM (
            SELECT q.id, q.updated_at, jsonb_build_object(
                'id', q.id, 'objective', q.objective, 'assignee_id', q.assignee_id,
                'assignee_name', a.display_name, 'status', q.status,
                'revision', q.revision, 'updated_by', q.updated_by, 'updated_at', q.updated_at,
                'evidence_ids', COALESCE((
                    SELECT jsonb_agg(e.evidence_id ORDER BY e.evidence_id)
                    FROM lookout.question_evidence e WHERE e.question_id = q.id
                ), '[]'::jsonb)
            ) AS item
            FROM lookout.question q JOIN lookout.actor a ON a.id = q.assignee_id
            WHERE q.investigation_id = i.id ORDER BY q.updated_at DESC, q.id LIMIT 100
        ) questions
    ), '[]'::jsonb),
    'members', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('id', id, 'name', display_name)
                         ORDER BY display_name, id)
        FROM (
            SELECT a.id, a.display_name FROM lookout.actor a
            JOIN lookout.membership m ON m.actor_id = a.id
            WHERE m.team_id = i.team_id AND m.active AND a.active
            ORDER BY a.display_name, a.id LIMIT 201
        ) members
    ), '[]'::jsonb),
    'recent_queries', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'id', id, 'query_id', query_id, 'started_at', started_at,
            'work', CASE WHEN query_id IS NULL THEN 'started' ELSE 'completed' END,
            'result', CASE WHEN query_id IS NULL THEN 'unconfirmed' ELSE 'available' END,
            'delivery', 'unknown'
        ) ORDER BY started_at DESC, id DESC)
        FROM (
            SELECT id, started_at, query_id FROM lookout.query_attempt
            WHERE investigation_id = i.id AND actor_id = $2::text::uuid
            ORDER BY started_at DESC, id DESC LIMIT 21
        ) attempts
    ), '[]'::jsonb)
)
FROM lookout.investigation i
JOIN lookout.alert_reference ar ON ar.id = i.alert_id AND ar.team_id = i.team_id
LEFT JOIN lookout.detectr_alert_overview d ON d.alert_id = ar.id AND d.team_id = i.team_id
WHERE i.id = $1::text::uuid
