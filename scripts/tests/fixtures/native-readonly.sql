-- pg_clickhouse v0.11.1 settings.c, pglink.c native_overrides(),
-- and http.c ch_http_simple_query(). No grant to change readonly itself.
CREATE SETTINGS PROFILE fdw_readonly_one SETTINGS
    readonly = 1 CONST,
    max_threads = 1 CONST,
    -- PG cleanup can precede termination of blocked Iceberg reads. Keep a
    -- native ceiling per fixture team across gateway processes and retries.
    max_concurrent_queries_for_user = 2 CONST,
    max_memory_usage = 100000000 CONST,
    max_execution_time = 60 CONST,
    max_result_rows = 200000 CONST,
    result_overflow_mode = 'throw' CONST,
    join_use_nulls = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    group_by_use_nulls = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    final = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    transform_null_in = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    -- default_format is an HTTP parameter, not a profile setting.
    output_format_native_encode_types_in_binary_format = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    output_format_native_write_json_as_string = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    session_timezone CHANGEABLE_IN_READONLY,
    date_time_output_format CHANGEABLE_IN_READONLY,
    format_tsv_null_representation CHANGEABLE_IN_READONLY,
    output_format_tsv_crlf_end_of_line = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    -- Trusted gateway request marker; diagnostic correlation, never authority.
    log_comment CHANGEABLE_IN_READONLY,
    -- Trusted gateway guard checks required attribute types in the actual
    -- native query, including after a foreign schema declaration goes stale.
    additional_table_filters CHANGEABLE_IN_READONLY,
    -- Separate application requirement: historical Iceberg evidence reads.
    iceberg_snapshot_id MIN 0 MAX 9223372036854775807 CHANGEABLE_IN_READONLY;
ALTER USER team_dmz SETTINGS PROFILE fdw_readonly_one;
ALTER USER team_core SETTINGS PROFILE fdw_readonly_one;

-- KILL QUERY internally selects these three columns. Scope metadata before
-- granting access; no global KILL QUERY permission or other-user visibility.
CREATE ROW POLICY OR REPLACE own_query_control ON system.processes
    USING user = currentUser() TO team_dmz,team_core;
GRANT SELECT(query_id,user,query) ON system.processes TO team_dmz,team_core;
