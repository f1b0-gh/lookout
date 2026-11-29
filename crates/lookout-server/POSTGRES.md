# PostgreSQL deployment and major upgrades

The investigation store works with PostgreSQL 19. The PostgreSQL 19 qualification
uses real database tests for additive migrations, shared investigations, evidence,
saved-search visibility and concurrent edits, and the separate rule registry.
The application uses its configured connection string; changing the database
endpoint does not require rebuilding Lookout.

Keep the investigation database and telemetry read source separate. An extension
binary such as `pg_wildcard` must be built against the target PostgreSQL major
version. A working investigation database does not qualify the extension, FDW
route or native source authority.

For a major upgrade, follow PostgreSQL's
[upgrade procedure](https://www.postgresql.org/docs/19/upgrading.html):

1. Create a separate target cluster. Use the newer PostgreSQL client's logical
   backup tools to export database contents, ownership, grants and roles. Never
   mount an older cluster's data directory into the newer server.
2. Restore and test the target before cutover. Compare all application tables,
   schema migration checksums, role attributes, table and column grants,
   constraints, indexes and sequences. Retain backups privately.
3. Stop and drain application writers for a final consistent transfer and
   comparison. Export a new private Nickel deployment with its new
   `database_file`; retain the original configuration.
4. Run `lookout-server migrate` with the migration role, then restart `serve`
   with the original application state, GNAP journals and identity settings.
   Do not run `init`, recreate accounts or reset investigations. Verify fresh
   analyst login and access to retained work.
5. Upgrade the telemetry source separately, install its matching extension and
   obtain fresh native adoption and source qualification. A new source process
   cannot reuse the old process's evidence. Follow the original approval workflow
   described in [SOURCES.md](SOURCES.md).

Retaining the previous database provides lossless rollback only before the first
write to the new cluster. Browser qualification can itself write query attempts,
results and activity. After that boundary, recovery requires reconciling those
writes; simply restoring the old connection would lose new work. Authority
journals must remain current and must not be rolled back with a database backup.
