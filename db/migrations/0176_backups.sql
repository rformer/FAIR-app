-- F-014 T-24 (F-014-AC-35, AC-36, AC-37; design §3.11, §5, ADR-022):
-- backup records.
--
--   * install.backup: one row per backup set (fair.backup.v1): set id,
--     purpose (data, or keys for a key store snapshot), origin (manual:
--     fairctl backup run or keys; scheduled: the fair-backup CronJob), the
--     point in time T it restores to, its components (name and kind), the
--     manifest's SHA-256, the destination's label (an S3 bucket and prefix
--     or a directory: never a credential, refused when it looks like one),
--     the release that wrote it, who ran it, and its state: running, then
--     once verified (the manifest signature and every chunk read back and
--     digested after writing) or failed with the reason. Append-only but
--     the state, which moves once (PF035).
--   * install.backup_key: the backup signing keys' public halves, recorded
--     the first time a set is written with each (append-only), so that a
--     verification trusts the key the installation recorded, not one read
--     beside the set.
--   * install.begin_backup, finish_backup, fail_backup (app_migrator:
--     fairctl and the CronJob, actor operator:<name> or system:backup);
--     install.backups(n) and install.backup_keys() for app_migrator and
--     app_posture (the Posture page, T-25's freshness check);
--     install.backup_configuration() for app_migrator (the configuration
--     a data set captures).
--   * Events backup.completed (configuration, info) and backup.failed
--     (system, high), in the finishing transaction.

CREATE TABLE install.backup (
  set_id          uuid        PRIMARY KEY,
  purpose         text        NOT NULL CHECK (purpose IN ('data', 'keys')),
  origin          text        NOT NULL CHECK (origin IN ('manual', 'scheduled')),
  destination     text        NOT NULL CHECK (char_length(destination) BETWEEN 1 AND 512 AND destination !~ '[[:cntrl:]]'),
  release         text        NOT NULL CHECK (release ~ '^[\x21-\x7e]{1,128}$'),
  operator        text        NOT NULL CHECK (char_length(btrim(operator)) BETWEEN 1 AND 220),
  state           text        NOT NULL CHECK (state IN ('running', 'verified', 'failed')),
  point_in_time   timestamptz,
  components      jsonb       CHECK (components IS NULL OR (jsonb_typeof(components) = 'array' AND octet_length(components::text) <= 65536)),
  manifest_digest text        CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
  error           text        CHECK (char_length(error) <= 2000),
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  CHECK ((state = 'running') = (finished_at IS NULL)),
  CHECK (state <> 'verified' OR (point_in_time IS NOT NULL AND components IS NOT NULL AND manifest_digest IS NOT NULL)),
  CHECK (state <> 'failed' OR error IS NOT NULL)
);
CREATE INDEX backup_started ON install.backup (started_at DESC);

CREATE TABLE install.backup_key (
  key_id      text        PRIMARY KEY CHECK (key_id ~ '^[0-9a-f]{64}$'),
  public_key  text        NOT NULL CHECK (public_key ~ '^-----BEGIN PUBLIC KEY-----' AND char_length(public_key) <= 1024),
  recorded_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON install.backup, install.backup_key FROM PUBLIC;
GRANT SELECT, INSERT ON install.backup, install.backup_key TO install_definer;
GRANT UPDATE (state, point_in_time, components, manifest_digest, error, finished_at) ON install.backup TO install_definer;

-- Rules (PF035), for every role: a backup row changes only by finishing,
-- once; keys never change; nothing is deleted or truncated.
CREATE FUNCTION install.backup_before_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF OLD.state <> 'running' OR NEW.state = 'running'
     OR (to_jsonb(NEW) - ARRAY['state', 'point_in_time', 'components', 'manifest_digest', 'error', 'finished_at'])
        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state', 'point_in_time', 'components', 'manifest_digest', 'error', 'finished_at']) THEN
    RAISE EXCEPTION 'install: a backup record changes only by finishing, once' USING ERRCODE = 'PF035', HINT = 'immutable';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER finish BEFORE UPDATE ON install.backup FOR EACH ROW EXECUTE FUNCTION install.backup_before_update();
CREATE TRIGGER no_delete BEFORE DELETE ON install.backup FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON install.backup_key FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.backup FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.backup_key FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

-- A backup event, in the caller's transaction.
CREATE FUNCTION install.backup_emit(type text, severity text, actor text, b install.backup, attrs jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('audit', jsonb_build_object('type', type, 'severity', severity, 'actor', actor, 'target', 'backup:' || b.set_id::text,
    'attributes', jsonb_build_object('set_id', b.set_id::text, 'purpose', b.purpose, 'origin', b.origin, 'destination', b.destination)
      || coalesce(attrs, '{}')));
$$;

-- A set is started: the row is running until finish_backup or fail_backup.
-- A destination label that looks like a credential is refused (PF035).
CREATE FUNCTION install.begin_backup(set_id uuid, purpose text, origin text, destination text, release text, actor text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM install.installation) THEN
    RAISE EXCEPTION 'install: no installation is recorded' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  IF destination ~ '://[^/]*@' OR audit.looks_secret(destination) THEN
    RAISE EXCEPTION 'install: a backup destination label never holds a credential' USING ERRCODE = 'PF035', HINT = 'secret';
  END IF;
  INSERT INTO install.backup (set_id, purpose, origin, destination, release, operator, state)
  VALUES (begin_backup.set_id, begin_backup.purpose, begin_backup.origin, begin_backup.destination, begin_backup.release, actor, 'running');
END $$;

-- A set written and verified after writing.
CREATE FUNCTION install.finish_backup(set_id uuid, point_in_time timestamptz, components jsonb, manifest_digest text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  b install.backup;
BEGIN
  UPDATE install.backup x SET state = 'verified', point_in_time = finish_backup.point_in_time, components = finish_backup.components,
    manifest_digest = finish_backup.manifest_digest, finished_at = now()
  WHERE x.set_id = finish_backup.set_id AND x.state = 'running'
  RETURNING * INTO b;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: backup % is not running', finish_backup.set_id USING ERRCODE = 'PF035', HINT = 'not_running';
  END IF;
  PERFORM install.backup_emit('backup.completed', 'info', b.operator, b, jsonb_build_object('manifest_digest', b.manifest_digest,
    'point_in_time', to_char(b.point_in_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), 'components', jsonb_array_length(b.components)::text));
END $$;

-- A set that could not be written or did not verify.
CREATE FUNCTION install.fail_backup(set_id uuid, error text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  b install.backup;
  e text := left(coalesce(nullif(btrim(error), ''), 'unknown'), 2000);
BEGIN
  IF audit.looks_secret(e) THEN
    e := 'the failure''s message was withheld (it looked like a credential)';
  END IF;
  UPDATE install.backup x SET state = 'failed', error = e, finished_at = now()
  WHERE x.set_id = fail_backup.set_id AND x.state = 'running'
  RETURNING * INTO b;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: backup % is not running', fail_backup.set_id USING ERRCODE = 'PF035', HINT = 'not_running';
  END IF;
  PERFORM install.backup_emit('backup.failed', 'high', b.operator, b, jsonb_build_object('error', left(b.error, 500)));
END $$;

-- The newest sets first.
CREATE FUNCTION install.backups(n integer) RETURNS SETOF install.backup
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM install.backup ORDER BY started_at DESC, set_id LIMIT least(greatest(coalesce(n, 50), 1), 1000);
$$;

-- One set.
CREATE FUNCTION install.backup_of(set_id uuid) RETURNS SETOF install.backup
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM install.backup x WHERE x.set_id = backup_of.set_id;
$$;

-- A signing key's public half, recorded once; the same again changes
-- nothing, a different key under the same id is refused.
CREATE FUNCTION install.record_backup_key(key_id text, public_key text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO install.backup_key (key_id, public_key) VALUES (record_backup_key.key_id, record_backup_key.public_key)
  ON CONFLICT DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM install.backup_key k WHERE k.key_id = record_backup_key.key_id AND k.public_key = record_backup_key.public_key) THEN
    RAISE EXCEPTION 'install: backup signing key % is recorded with another public key', record_backup_key.key_id USING ERRCODE = 'PF035', HINT = 'immutable';
  END IF;
END $$;

CREATE FUNCTION install.backup_keys() RETURNS SETOF install.backup_key
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM install.backup_key ORDER BY recorded_at, key_id;
$$;

-- The configuration a data set captures (design §3.11): the installation,
-- its decisions, releases and their install reports (install.status()),
-- and the current licence as its fair.license-file.v1 fields. Nothing in
-- it is secret (refused on the way in).
CREATE FUNCTION install.backup_configuration() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object('status', install.status(),
    'license', (SELECT jsonb_build_object('license', l.document, 'signature', l.signature, 'key_id', l.key_id)
                FROM install.license l WHERE l.superseded_at IS NULL));
$$;

REVOKE ALL ON FUNCTION install.backup_configuration() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.backup_configuration() TO app_migrator;

REVOKE ALL ON FUNCTION install.backup_emit(text, text, text, install.backup, jsonb), install.begin_backup(uuid, text, text, text, text, text),
  install.finish_backup(uuid, timestamptz, jsonb, text), install.fail_backup(uuid, text), install.backups(integer), install.backup_of(uuid),
  install.record_backup_key(text, text), install.backup_keys() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.begin_backup(uuid, text, text, text, text, text), install.finish_backup(uuid, timestamptz, jsonb, text),
  install.fail_backup(uuid, text), install.record_backup_key(text, text) TO app_migrator;
GRANT EXECUTE ON FUNCTION install.backups(integer), install.backup_of(uuid), install.backup_keys() TO app_migrator, app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;
