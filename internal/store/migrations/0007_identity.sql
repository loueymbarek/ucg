-- What the verified identity token of the pipeline said. A release that was asked for with a registered key
-- has none, and level L1.
alter table releases
    add column identity json,
    add constraint releases_identity_check check ((identity is null) = (pipeline_key_id !~ '^ci:') and (identity is not null or assurance_level = 1));
