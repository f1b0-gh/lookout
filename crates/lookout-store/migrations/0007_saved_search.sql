CREATE TABLE lookout.saved_search (
    id uuid PRIMARY KEY,
    team_id uuid NOT NULL REFERENCES lookout.team,
    owner_id uuid NOT NULL REFERENCES lookout.actor,
    visibility text NOT NULL CHECK(visibility IN ('private','team')),
    deleted boolean NOT NULL DEFAULT false,
    title text NOT NULL,
    sql text NOT NULL,
    revision bigint NOT NULL CHECK(revision > 0),
    updated_by uuid NOT NULL REFERENCES lookout.actor,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK((deleted AND title='' AND sql='') OR
        (NOT deleted AND octet_length(title) BETWEEN 1 AND 256 AND title ~ '[^[:space:]]'
         AND octet_length(sql) BETWEEN 1 AND 32768 AND sql ~ '[^[:space:]]'))
);
CREATE INDEX saved_search_team_idx ON lookout.saved_search(team_id,id);
