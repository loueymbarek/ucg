-- What the CI system itself said about the run of a release (task 2.8). Without it there is no level L3.
alter table releases
    add column cross_check json,
    add constraint releases_cross_check check (cross_check is null and assurance_level < 3 or identity is not null and (assurance_level < 3 or coalesce(cross_check ->> 'confirmed', '') = 'true'));
