-- F-014 T-28 (F-014-AC-29 to AC-34; design §3.10, §5): upgrade and
-- rollback records.
--
--   * install.release gains previous_release: the release an upgrade or a
--     rollback left (NULL for installs and restores). Both releases are in
--     the record and in the events (AC-34).
--   * install.upgrade_status() (app_migrator): what fairctl upgrade and
--     rollback check before changing anything: the installation's state and
--     mode, the running release (the newest succeeded release record), the
--     unfinished upgrade if one exists (a resumed upgrade continues it), and
--     the newest upgrade record (a rollback returns to its previous
--     release).
--   * install.begin_upgrade: the upgrade's release record (kind upgrade),
--     while the installation is open (or upgrading: a resumed run), from the
--     running release only; the same upgrade again returns the same record;
--     an unfinished upgrade to another release is refused (PF035). Event
--     install.upgrade_started with both releases.
--   * install.finish_upgrade: the record finished succeeded or failed (the
--     step that failed); the installation back to open if it was upgrading.
--     Events install.upgrade_completed or install.upgrade_failed.
--   * install.record_rollback: a rollback to the previous release of the
--     newest upgrade (fairctl rollback, after helm rollback): a finished
--     release record of kind rollback, the installation open, event
--     install.rolled_back. The schema is not rolled back (forward-only
--     migrations, expand then contract; the schema before the upgrade
--     comes back only by restore, ADR-005 amendment 2).
--   * PF035 refusals, the hint naming the rule.

ALTER TABLE install.release ADD COLUMN previous_release text
  CHECK (previous_release ~ '^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$');
ALTER TABLE install.release ADD CONSTRAINT release_previous_kind CHECK (previous_release IS NULL OR kind IN ('upgrade', 'rollback'));

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

-- What an upgrade or a rollback checks first.
CREATE FUNCTION install.upgrade_status() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object(
    'installation', (SELECT jsonb_build_object('installation_id', i.installation_id, 'mode', i.mode, 'state', i.state)
                     FROM install.installation i),
    'running', (SELECT jsonb_build_object('id', r.id, 'release', r.release, 'kind', r.kind, 'manifest_digest', r.manifest_digest,
                  'finished_at', r.finished_at)
                FROM install.release r WHERE r.outcome = 'succeeded' ORDER BY r.finished_at DESC, r.started_at DESC LIMIT 1),
    'unfinished', (SELECT jsonb_build_object('id', r.id, 'release', r.release, 'manifest_digest', r.manifest_digest,
                     'previous_release', r.previous_release, 'started_at', r.started_at)
                   FROM install.release r WHERE r.kind = 'upgrade' AND r.finished_at IS NULL ORDER BY r.started_at DESC LIMIT 1),
    'last_upgrade', (SELECT jsonb_build_object('id', r.id, 'release', r.release, 'previous_release', r.previous_release,
                       'outcome', r.outcome, 'started_at', r.started_at, 'finished_at', r.finished_at,
                       'rolled_back', EXISTS (SELECT 1 FROM install.release b WHERE b.kind = 'rollback' AND b.started_at > r.started_at))
                     FROM install.release r WHERE r.kind = 'upgrade' ORDER BY r.started_at DESC LIMIT 1));
$$;

-- An upgrade's release record (fairctl upgrade, before anything changes in
-- the cluster). Resumable: the same upgrade again returns its record.
CREATE FUNCTION install.begin_upgrade(release text, manifest_digest text, package_digest text, component_definition_digest text,
  previous_release text, operator text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i   install.installation;
  run install.release;
  u   install.release;
  rid uuid;
BEGIN
  IF btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'install: an upgrade names its operator' USING ERRCODE = 'PF035', HINT = 'operator';
  END IF;
  SELECT * INTO i FROM install.installation FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no installation is recorded' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  SELECT * INTO u FROM install.release r WHERE r.kind = 'upgrade' AND r.finished_at IS NULL ORDER BY r.started_at DESC LIMIT 1;
  IF FOUND THEN
    IF u.release = begin_upgrade.release AND u.manifest_digest = begin_upgrade.manifest_digest
       AND u.previous_release = begin_upgrade.previous_release THEN
      RETURN u.id;
    END IF;
    RAISE EXCEPTION 'install: the upgrade to % is unfinished; resume it with that release''s package', u.release
      USING ERRCODE = 'PF035', HINT = 'upgrade_unfinished';
  END IF;
  IF i.state <> 'open' THEN
    RAISE EXCEPTION 'install: the installation is %; only an open installation is upgraded', i.state USING ERRCODE = 'PF035', HINT = 'state';
  END IF;
  SELECT * INTO run FROM install.release r WHERE r.outcome = 'succeeded' ORDER BY r.finished_at DESC, r.started_at DESC LIMIT 1;
  IF NOT FOUND OR run.release <> begin_upgrade.previous_release THEN
    RAISE EXCEPTION 'install: the installation runs %, not %', coalesce(run.release, 'no recorded release'), begin_upgrade.previous_release
      USING ERRCODE = 'PF035', HINT = 'running_release';
  END IF;
  INSERT INTO install.release (release, kind, manifest_digest, package_digest, component_definition_digest, operator, previous_release)
  VALUES (begin_upgrade.release, 'upgrade', begin_upgrade.manifest_digest, begin_upgrade.package_digest,
    begin_upgrade.component_definition_digest, btrim(begin_upgrade.operator), begin_upgrade.previous_release)
  RETURNING id INTO rid;
  PERFORM install.emit('install.upgrade_started', operator, 'install_release:' || rid,
    jsonb_build_object('release_id', rid::text, 'from_release', begin_upgrade.previous_release, 'to_release', begin_upgrade.release,
      'manifest_digest', begin_upgrade.manifest_digest));
  RETURN rid;
END $$;

-- The upgrade's end: succeeded, or failed at a step. The installation is
-- open again either way (a failed upgrade leaves a runnable release:
-- fairctl rollback returns to the previous images, AC-33).
CREATE FUNCTION install.finish_upgrade(release_id uuid, outcome text, failed_step text, operator text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r install.release;
BEGIN
  IF outcome NOT IN ('succeeded', 'failed') THEN
    RAISE EXCEPTION 'install: an upgrade ends succeeded or failed' USING ERRCODE = 'PF035', HINT = 'outcome';
  END IF;
  IF outcome = 'failed' AND coalesce(failed_step, '') !~ '^[a-z][a-z0-9_:-]{0,63}$' THEN
    RAISE EXCEPTION 'install: a failed upgrade names the step that failed' USING ERRCODE = 'PF035', HINT = 'failed_step';
  END IF;
  SELECT * INTO r FROM install.release x WHERE x.id = finish_upgrade.release_id FOR UPDATE;
  IF NOT FOUND OR r.kind <> 'upgrade' THEN
    RAISE EXCEPTION 'install: no upgrade record %', release_id USING ERRCODE = 'PF035', HINT = 'not_found';
  END IF;
  IF r.finished_at IS NOT NULL THEN
    IF r.outcome = finish_upgrade.outcome THEN
      RETURN; -- a resumed run's second report
    END IF;
    RAISE EXCEPTION 'install: the upgrade to % already ended %', r.release, r.outcome USING ERRCODE = 'PF035', HINT = 'release_finished';
  END IF;
  PERFORM install.finish_release(r.id, finish_upgrade.outcome);
  IF install.state() = 'upgrading' THEN
    PERFORM install.set_state('open', CASE WHEN outcome = 'succeeded' THEN 'upgraded to ' || r.release
                                           ELSE 'upgrade to ' || r.release || ' failed' END, operator);
  END IF;
  IF outcome = 'succeeded' THEN
    PERFORM install.emit('install.upgrade_completed', operator, 'install_release:' || r.id,
      jsonb_build_object('release_id', r.id::text, 'from_release', r.previous_release, 'to_release', r.release));
  ELSE
    PERFORM install.emit('install.upgrade_failed', operator, 'install_release:' || r.id,
      jsonb_build_object('release_id', r.id::text, 'from_release', r.previous_release, 'to_release', r.release, 'failed_step', failed_step));
  END IF;
END $$;

-- A rollback to the previous release of the newest upgrade (the images;
-- the schema stays). Recorded finished, the installation open.
CREATE FUNCTION install.record_rollback(release text, manifest_digest text, reason text, operator text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  u   install.release;
  rid uuid;
BEGIN
  IF btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'install: a rollback names its operator' USING ERRCODE = 'PF035', HINT = 'operator';
  END IF;
  IF btrim(coalesce(reason, '')) = '' OR char_length(reason) > 1000 THEN
    RAISE EXCEPTION 'install: a rollback states its reason (at most 1,000 characters)' USING ERRCODE = 'PF035', HINT = 'reason';
  END IF;
  IF audit.looks_secret(reason) THEN
    RAISE EXCEPTION 'install: the rollback reason looks like a secret' USING ERRCODE = 'PF035', HINT = 'secret';
  END IF;
  PERFORM 1 FROM install.installation FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no installation is recorded' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  IF install.state() NOT IN ('open', 'upgrading') THEN
    RAISE EXCEPTION 'install: the installation is %; a rollback needs it open or upgrading', install.state()
      USING ERRCODE = 'PF035', HINT = 'state';
  END IF;
  SELECT * INTO u FROM install.release r WHERE r.kind IN ('upgrade', 'rollback', 'install', 'restore') ORDER BY r.started_at DESC LIMIT 1;
  IF NOT FOUND OR u.kind <> 'upgrade' THEN
    RAISE EXCEPTION 'install: the newest release record is not an upgrade; there is nothing to roll back' USING ERRCODE = 'PF035',
      HINT = 'no_upgrade';
  END IF;
  IF u.previous_release <> record_rollback.release THEN
    RAISE EXCEPTION 'install: the upgrade to % came from %, not %', u.release, u.previous_release, record_rollback.release
      USING ERRCODE = 'PF035', HINT = 'previous_release';
  END IF;
  IF u.finished_at IS NULL THEN
    PERFORM install.finish_release(u.id, 'failed');
    PERFORM install.emit('install.upgrade_failed', operator, 'install_release:' || u.id,
      jsonb_build_object('release_id', u.id::text, 'from_release', u.previous_release, 'to_release', u.release, 'failed_step', 'rolled_back'));
  END IF;
  INSERT INTO install.release (release, kind, manifest_digest, operator, previous_release, finished_at, outcome)
  VALUES (record_rollback.release, 'rollback', record_rollback.manifest_digest, btrim(operator), u.release, now(), 'succeeded')
  RETURNING id INTO rid;
  IF install.state() = 'upgrading' THEN
    PERFORM install.set_state('open', 'rolled back to ' || record_rollback.release, operator);
  END IF;
  PERFORM install.emit('install.rolled_back', operator, 'install_release:' || rid,
    jsonb_build_object('release_id', rid::text, 'upgrade_id', u.id::text, 'from_release', u.release, 'to_release', record_rollback.release,
      'reason', btrim(reason)));
  RETURN rid;
END $$;

REVOKE ALL ON FUNCTION install.upgrade_status(), install.begin_upgrade(text, text, text, text, text, text),
  install.finish_upgrade(uuid, text, text, text), install.record_rollback(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.upgrade_status(), install.begin_upgrade(text, text, text, text, text, text),
  install.finish_upgrade(uuid, text, text, text), install.record_rollback(text, text, text, text) TO app_migrator;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;
