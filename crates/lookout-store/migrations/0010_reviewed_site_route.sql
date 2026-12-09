-- Only the registry owner locks an active tenant row. The separately granted reader keeps
-- its database transaction open through response delivery and receives no table write privilege.
CREATE FUNCTION lookout.retain_active_site_route(read_tenant text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT t.team_id
    FROM lookout.registry_tenant AS t
    WHERE t.tenant = read_tenant AND t.active
    FOR SHARE OF t
$$;
REVOKE ALL ON FUNCTION lookout.retain_active_site_route(text) FROM PUBLIC;
