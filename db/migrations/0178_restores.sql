-- F-014 T-26 (F-014-AC-37, AC-38, AC-40; design §3.11, §5, ADR-022):
-- restores.
--
--   * install.restore: one row per restore (fairctl restore): the data set
--     restored (its manifest's SHA-256 and point in time T), the key
--     snapshot it took the keys from, the recovery target, whether it went
--     to a new cluster, the release, who ran it and its state: restoring
--     until a verification passes (verified), failed while one does not.
--     Its identity never changes (PF035).
--   * install.restore_check: every verification of a restore (append-only):
--     passed or not, and the report (fairctl restore and restore verify;
--     design §3.11, AC-38).
--   * install.begin_restore (app_migrator, on the restored database): moves
--     the installation to restoring (every service answers 503
--     installation_closed but health), records the restore and
--     restore.started, finishes the restored set's own backup row (running
--     at T: it was verified after writing) and fails the other sets
--     running at T (interrupted by the restore).
--   * install.reverify_restore: closes the installation again for another
--     verification (fairctl restore verify).
--   * install.record_restore_check: records a verification; passed, the
--     restore is verified, the installation opens and restore.verified is
--     recorded; otherwise it stays closed with restore.failed.
--   * audit.restore_versions and report.restore_versions (definer functions,
--     only while restoring): the version identifiers the stores gave the
--     re-put objects replace the recorded ones (audit.archive,
--     audit.export, report.file), with restore.objects_mapped.
--   * audit.restore_references and report.restore_references: every object
--     the database references, with its recorded digest (AC-38).
--   * posture.mac_mismatches() for app_migrator (AC-38).

CREATE TABLE install.restore (
  restore_id      uuid        PRIMARY KEY,
  set_id          uuid        NOT NULL,
  key_set_id      uuid,
  manifest_digest text        NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
  point_in_time   timestamptz NOT NULL,
  target_time     timestamptz,
  target_lsn      text        CHECK (target_lsn IS NULL OR target_lsn ~ '^[0-9A-F]{1,8}/[0-9A-F]{1,8}$'),
  new_cluster     boolean     NOT NULL,
  release         text        NOT NULL CHECK (release ~ '^[\x21-\x7e]{1,128}$'),
  operator        text        NOT NULL CHECK (char_length(btrim(operator)) BETWEEN 1 AND 220),
  state           text        NOT NULL CHECK (state IN ('restoring', 'verified', 'failed')),
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  CHECK ((state = 'verified') = (finished_at IS NOT NULL))
);
CREATE INDEX restore_started ON install.restore (started_at DESC);

CREATE TABLE install.restore_check (
  id          bigserial   PRIMARY KEY,
  restore_id  uuid        NOT NULL REFERENCES install.restore (restore_id),
  ok          boolean     NOT NULL,
  report      jsonb       NOT NULL CHECK (jsonb_typeof(report) = 'object' AND octet_length(report::text) <= 1048576),
  operator    text        NOT NULL CHECK (char_length(btrim(operator)) BETWEEN 1 AND 220),
  checked_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX restore_check_of ON install.restore_check (restore_id, id DESC);

REVOKE ALL ON install.restore, install.restore_check FROM PUBLIC;
REVOKE ALL ON SEQUENCE install.restore_check_id_seq FROM PUBLIC;
GRANT SELECT, INSERT ON install.restore, install.restore_check TO install_definer;
GRANT UPDATE (state, finished_at) ON install.restore TO install_definer;
GRANT USAGE ON SEQUENCE install.restore_check_id_seq TO install_definer;

-- Rules (PF035), for every role: a restore keeps its identity; checks never
-- change; nothing is deleted or truncated.
CREATE FUNCTION install.restore_before_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (to_jsonb(NEW) - ARRAY['state', 'finished_at']) IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state', 'finished_at']) THEN
    RAISE EXCEPTION 'install: a restore keeps what it restored' USING ERRCODE = 'PF035', HINT = 'immutable';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER fixed BEFORE UPDATE ON install.restore FOR EACH ROW EXECUTE FUNCTION install.restore_before_update();
CREATE TRIGGER no_delete BEFORE DELETE ON install.restore FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON install.restore_check FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.restore FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.restore_check FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();

-- report.file's version may change only through report.restore_versions,
-- while the installation is restoring (as 0133 otherwise).
CREATE OR REPLACE FUNCTION report.file_before_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.version_id IS DISTINCT FROM OLD.version_id
     AND (NEW.run_id, NEW.format, NEW.object_key, NEW.size, NEW.sha256, NEW.created_at, NEW.purged_at)
         IS NOT DISTINCT FROM (OLD.run_id, OLD.format, OLD.object_key, OLD.size, OLD.sha256, OLD.created_at, OLD.purged_at)
     AND current_setting('fair.restore_versions', true) = 'on' AND install.state() = 'restoring' THEN
    RETURN NEW;
  END IF;
  IF (NEW.run_id, NEW.format, NEW.object_key, NEW.version_id, NEW.size, NEW.sha256, NEW.created_at)
     IS DISTINCT FROM (OLD.run_id, OLD.format, OLD.object_key, OLD.version_id, OLD.size, OLD.sha256, OLD.created_at)
     OR OLD.purged_at IS NOT NULL OR NEW.purged_at IS NULL THEN
    RAISE EXCEPTION 'report: a file is only marked purged, once' USING ERRCODE = 'PF029', HINT = 'file_fixed';
  END IF;
  RETURN NEW;
END $$;

GRANT UPDATE (version_id) ON audit.archive TO audit_definer;
GRANT UPDATE (version_id) ON report.file TO report_definer;
GRANT USAGE ON SCHEMA install TO report_definer;
SET ROLE install_definer;
GRANT EXECUTE ON FUNCTION install.state() TO report_definer;
RESET ROLE;
SET LOCAL ROLE fair_owner;

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

CREATE FUNCTION install.restore_emit(type text, severity text, r install.restore, attrs jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('audit', jsonb_build_object('type', type, 'severity', severity, 'actor', 'operator:' || btrim(r.operator),
    'target', 'restore:' || r.restore_id::text,
    'attributes', jsonb_build_object('restore_id', r.restore_id::text, 'set_id', r.set_id::text, 'manifest_digest', r.manifest_digest,
      'point_in_time', to_char(r.point_in_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), 'new_cluster', r.new_cluster::text,
      'release', r.release) || coalesce(attrs, '{}')));
$$;

-- A restore begins on the restored database (fairctl restore, before any
-- service runs): the installation closes (restoring), the restore is
-- recorded with restore.started, and the backup rows the database holds
-- as running at T are finished: the restored set as verified (it was, after
-- writing, and again before this restore read it), any other as failed.
-- The same restore again closes the installation again (resume).
CREATE FUNCTION install.begin_restore(restore_id uuid, set_id uuid, key_set_id uuid, manifest_digest text, point_in_time timestamptz,
  components jsonb, target_time timestamptz, target_lsn text, new_cluster boolean, release text, operator text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r install.restore;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM install.installation) THEN
    RAISE EXCEPTION 'install: no installation is recorded in the restored database' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  PERFORM install.set_state('restoring', 'restore ' || begin_restore.restore_id::text, operator);
  SELECT * INTO r FROM install.restore x WHERE x.restore_id = begin_restore.restore_id;
  IF FOUND THEN
    IF (r.set_id, r.manifest_digest) IS DISTINCT FROM (begin_restore.set_id, begin_restore.manifest_digest) THEN
      RAISE EXCEPTION 'install: restore % restored another set', begin_restore.restore_id USING ERRCODE = 'PF035', HINT = 'immutable';
    END IF;
    RETURN 'resumed';
  END IF;
  IF jsonb_typeof(components) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'install: a restore names the set''s components' USING ERRCODE = 'PF035', HINT = 'components';
  END IF;
  INSERT INTO install.restore (restore_id, set_id, key_set_id, manifest_digest, point_in_time, target_time, target_lsn, new_cluster, release,
    operator, state)
  VALUES (begin_restore.restore_id, begin_restore.set_id, begin_restore.key_set_id, begin_restore.manifest_digest, begin_restore.point_in_time,
    begin_restore.target_time, begin_restore.target_lsn, begin_restore.new_cluster, begin_restore.release, btrim(operator), 'restoring')
  RETURNING * INTO r;
  UPDATE install.backup b SET state = 'verified', point_in_time = begin_restore.point_in_time, components = begin_restore.components,
    manifest_digest = begin_restore.manifest_digest, finished_at = now()
  WHERE b.set_id = begin_restore.set_id AND b.state = 'running';
  UPDATE install.backup b SET state = 'failed', finished_at = now(),
    error = 'unfinished at the restored point in time (restore ' || begin_restore.restore_id::text || '); its outcome is not in this database'
  WHERE b.state = 'running' AND b.set_id <> begin_restore.set_id;
  PERFORM install.restore_emit('restore.started', 'high', r, jsonb_build_object('key_set_id', coalesce(r.key_set_id::text, '')));
  RETURN 'started';
END $$;

-- Another verification of a restore closes the installation until it
-- passes (fairctl restore verify).
CREATE FUNCTION install.reverify_restore(restore_id uuid, operator text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM install.restore x WHERE x.restore_id = reverify_restore.restore_id) THEN
    RAISE EXCEPTION 'install: no restore %', reverify_restore.restore_id USING ERRCODE = 'PF035', HINT = 'not_found';
  END IF;
  PERFORM install.set_state('restoring', 'verifying restore ' || reverify_restore.restore_id::text, operator);
  UPDATE install.restore x SET state = 'restoring', finished_at = NULL
  WHERE x.restore_id = reverify_restore.restore_id AND x.state <> 'restoring';
END $$;

-- A verification's outcome (AC-38): passed, the restore is verified and the
-- installation opens; otherwise it stays closed, with the report.
CREATE FUNCTION install.record_restore_check(restore_id uuid, ok boolean, report jsonb, operator text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r install.restore;
BEGIN
  SELECT * INTO r FROM install.restore x WHERE x.restore_id = record_restore_check.restore_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no restore %', record_restore_check.restore_id USING ERRCODE = 'PF035', HINT = 'not_found';
  END IF;
  IF install.state() <> 'restoring' THEN
    RAISE EXCEPTION 'install: a restore is verified while the installation is restoring' USING ERRCODE = 'PF035', HINT = 'not_restoring';
  END IF;
  PERFORM install.refuse_secrets('verification report', report);
  INSERT INTO install.restore_check (restore_id, ok, report, operator) VALUES (r.restore_id, ok, report, btrim(operator));
  IF ok THEN
    UPDATE install.restore x SET state = 'verified', finished_at = now() WHERE x.restore_id = r.restore_id RETURNING * INTO r;
    PERFORM install.restore_emit('restore.verified', 'high', r, NULL);
    PERFORM install.set_state('open', 'restore ' || r.restore_id::text || ' verified', operator);
    RETURN 'open';
  END IF;
  UPDATE install.restore x SET state = 'failed', finished_at = NULL WHERE x.restore_id = r.restore_id RETURNING * INTO r;
  PERFORM install.restore_emit('restore.failed', 'high', r, jsonb_build_object('failed',
    left(coalesce((SELECT string_agg(c->>'name', ' ' ORDER BY c->>'name') FROM jsonb_array_elements(report->'checks') c
                   WHERE (c->>'ok') = 'false'), ''), 500)));
  RETURN 'restoring';
END $$;

CREATE FUNCTION install.restores(n integer) RETURNS SETOF install.restore
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM install.restore ORDER BY started_at DESC, restore_id LIMIT least(greatest(coalesce(n, 20), 1), 1000);
$$;

CREATE FUNCTION install.restore_checks(of_restore uuid) RETURNS SETOF install.restore_check
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM install.restore_check c WHERE c.restore_id = of_restore ORDER BY c.id DESC;
$$;

REVOKE ALL ON FUNCTION install.restore_emit(text, text, install.restore, jsonb),
  install.begin_restore(uuid, uuid, uuid, text, timestamptz, jsonb, timestamptz, text, boolean, text, text),
  install.reverify_restore(uuid, text), install.record_restore_check(uuid, boolean, jsonb, text), install.restores(integer),
  install.restore_checks(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.begin_restore(uuid, uuid, uuid, text, timestamptz, jsonb, timestamptz, text, boolean, text, text),
  install.reverify_restore(uuid, text), install.record_restore_check(uuid, boolean, jsonb, text) TO app_migrator;
GRANT EXECUTE ON FUNCTION install.restores(integer), install.restore_checks(uuid) TO app_migrator, app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;

-- The audit trail's stored objects (audit_definer keeps CREATE on its
-- schema, 0066).
SET ROLE audit_definer;

-- The versions the audit store gave the re-put objects replace the recorded
-- ones (audit.archive, audit.export), only while restoring; mapping is
-- [{key, from, to}]. Returns the rows changed.
CREATE FUNCTION audit.restore_versions(of_restore uuid, mapping jsonb, operator text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  n integer := 0;
  k integer;
  m jsonb;
BEGIN
  IF install.state() <> 'restoring' THEN
    RAISE EXCEPTION 'audit.restore_versions: only while the installation is restoring' USING ERRCODE = 'PF012', HINT = 'not_restoring';
  END IF;
  IF jsonb_typeof(mapping) IS DISTINCT FROM 'array' OR btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'audit.restore_versions: a mapping array and an operator are required' USING ERRCODE = 'PF004';
  END IF;
  FOR m IN SELECT * FROM jsonb_array_elements(mapping) LOOP
    IF btrim(coalesce(m->>'key', '')) = '' OR btrim(coalesce(m->>'from', '')) = '' OR btrim(coalesce(m->>'to', '')) = '' THEN
      RAISE EXCEPTION 'audit.restore_versions: every entry names a key, the recorded version and the new one' USING ERRCODE = 'PF004';
    END IF;
    UPDATE audit.archive a SET version_id = m->>'to' WHERE a.object_key = m->>'key' AND a.version_id = m->>'from';
    GET DIAGNOSTICS k = ROW_COUNT;
    n := n + k;
    UPDATE audit.export e SET object_version = m->>'to' WHERE e.object_key = m->>'key' AND e.object_version = m->>'from';
    GET DIAGNOSTICS k = ROW_COUNT;
    n := n + k;
  END LOOP;
  PERFORM audit.submit(jsonb_build_object('type', 'restore.objects_mapped', 'severity', 'high', 'actor', 'operator:' || btrim(operator),
    'target', 'restore:' || of_restore::text, 'attributes', jsonb_build_object('restore_id', of_restore::text, 'store', 'audit-store',
      'objects', jsonb_array_length(mapping)::text, 'rows', n::text)));
  RETURN n;
END $$;

-- Every object the trail references, with its recorded digest: archives
-- not destroyed, ready exports, and the write-once checkpoint copies (by
-- key; the full verification compares their content).
CREATE FUNCTION audit.restore_references()
RETURNS TABLE (store text, object_key text, version_id text, sha256 text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT 'audit-store', a.object_key, a.version_id, encode(a.digest, 'hex') FROM audit.archive a WHERE a.destroyed_at IS NULL
  UNION ALL
  SELECT 'audit-store', e.object_key, e.object_version, encode(e.digest, 'hex') FROM audit.export e WHERE e.status = 'ready'
  UNION ALL
  SELECT 'audit-worm', c.worm_key, NULL, NULL FROM audit.checkpoint c WHERE c.worm_key IS NOT NULL
  ORDER BY 1, 2, 3;
$$;

REVOKE ALL ON FUNCTION audit.restore_versions(uuid, jsonb, text), audit.restore_references() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.restore_versions(uuid, jsonb, text), audit.restore_references() TO app_migrator;
RESET ROLE;
SET LOCAL ROLE fair_owner;

-- The report store's files.
GRANT CREATE ON SCHEMA report TO report_definer;
SET ROLE report_definer;

CREATE FUNCTION report.restore_versions(of_restore uuid, mapping jsonb, operator text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  n integer := 0;
  k integer;
  m jsonb;
BEGIN
  IF install.state() <> 'restoring' THEN
    RAISE EXCEPTION 'report.restore_versions: only while the installation is restoring' USING ERRCODE = 'PF029', HINT = 'not_restoring';
  END IF;
  IF jsonb_typeof(mapping) IS DISTINCT FROM 'array' OR btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'report.restore_versions: a mapping array and an operator are required' USING ERRCODE = 'PF029', HINT = 'mapping';
  END IF;
  PERFORM set_config('fair.restore_versions', 'on', true);
  FOR m IN SELECT * FROM jsonb_array_elements(mapping) LOOP
    IF btrim(coalesce(m->>'key', '')) = '' OR btrim(coalesce(m->>'from', '')) = '' OR btrim(coalesce(m->>'to', '')) = '' THEN
      RAISE EXCEPTION 'report.restore_versions: every entry names a key, the recorded version and the new one' USING ERRCODE = 'PF029', HINT = 'mapping';
    END IF;
    UPDATE report.file f SET version_id = m->>'to' WHERE f.object_key = m->>'key' AND f.version_id = m->>'from';
    GET DIAGNOSTICS k = ROW_COUNT;
    n := n + k;
  END LOOP;
  PERFORM set_config('fair.restore_versions', 'off', true);
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('audit', jsonb_build_object('type', 'restore.objects_mapped', 'severity', 'high', 'actor', 'operator:' || btrim(operator),
    'target', 'restore:' || of_restore::text, 'attributes', jsonb_build_object('restore_id', of_restore::text, 'store', 'report-store',
      'objects', jsonb_array_length(mapping)::text, 'rows', n::text)));
  RETURN n;
END $$;

CREATE FUNCTION report.restore_references()
RETURNS TABLE (store text, object_key text, version_id text, sha256 text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT 'report-store', f.object_key, f.version_id, f.sha256 FROM report.file f WHERE f.purged_at IS NULL ORDER BY 2, 3;
$$;

REVOKE ALL ON FUNCTION report.restore_versions(uuid, jsonb, text), report.restore_references() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION report.restore_versions(uuid, jsonb, text), report.restore_references() TO app_migrator;
RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA report FROM report_definer;
GRANT USAGE ON SCHEMA report TO app_migrator;

-- The row MACs (AC-38).
SET ROLE posture_definer;
GRANT EXECUTE ON FUNCTION posture.mac_mismatches() TO app_migrator;
RESET ROLE;
SET LOCAL ROLE fair_owner;
GRANT USAGE ON SCHEMA posture TO app_migrator;
