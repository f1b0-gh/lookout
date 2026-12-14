ALTER TABLE lookout.alert_reference ADD COLUMN context text
    CONSTRAINT alert_context_bounds CHECK (
        context IS NULL OR (
            octet_length(context) <= 2048 AND context ~ '[^[:space:]]'
        )
    );
