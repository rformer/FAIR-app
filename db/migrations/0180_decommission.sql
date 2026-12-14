-- F-014 T-30 (F-014-AC-47 to AC-50; design §3.14; F-002 amendment, design
-- §10 item 6): uninstall and decommissioning records, and the audit
-- trail's final run.
--
--   * install.record_uninstall (app_migrator: fairctl uninstall): records
--     install.uninstalled with what was kept; the installation's state is
--     left as it is, so the same release installed again over the kept
--     data serves it. Refused while installing (fairctl install remove is
--     for that).
--   * install.decommission (one row) and install.decommission_start
--     (app_migrator: fairctl decommission export): the installation moves
--     to decommissioning, install.decommission_started is recorded; the
--     same call again changes nothing. The platform keeps serving while it
--     decommissions (the final exports go through it).
--   * install.final_export and install.record_final_export: each final
--     export fairctl took and verified (kind, file name, SHA-256, size,
--     details without secrets), recorded with install.final_export_recorded
--     while decommissioning; append-only, the latest per kind counts.
--     install.decommission_status() for app_migrator.
--   * audit.final_export_request (app_audit, decommissioning only): the
--     audit evidence export of the whole trail, requested by the installer
--     (iam.installer_user()) over every business unit with no filter, made
--     by the audit service's own exporter code (fairctl, as app_audit).
--   * audit.archive_final_candidates (app_audit, decommissioning only):
--     every closed, unarchived segment with records whatever its age (the
--     archiver's final run); audit.final_state(): what is left in the
--     database (intake, records not archived, active legal holds).
--
-- Nothing here deletes anything: destruction is fairctl decommission
-- destroy's, outside the database (it drops it), and refuses while records
-- are held only in the database or a legal hold is active.

CREATE TABLE install.decommission (
  singleton   boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
  started_at  timestamptz NOT NULL DEFAULT now(),
  operator    text        NOT NULL CHECK (char_length(btrim(operator)) BETWEEN 1 AND 200),
  reason      text        CHECK (char_length(reason) <= 1000)
);

CREATE TABLE install.final_export (
  id          bigserial   PRIMARY KEY,
  kind        text        NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_.:-]{0,63}$'),
  file        text        NOT NULL CHECK (file ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
  sha256      text        NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size        bigint      NOT NULL CHECK (size >= 0),
  detail      jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail) = 'object' AND octet_length(detail::text) <= 16384),
  operator    text        NOT NULL CHECK (char_length(btrim(operator)) BETWEEN 1 AND 200),
  verified_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX final_export_kind ON install.final_export (kind, id DESC);

REVOKE ALL ON install.decommission, install.final_export FROM PUBLIC;
REVOKE ALL ON SEQUENCE install.final_export_id_seq FROM PUBLIC;
GRANT SELECT, INSERT ON install.decommission, install.final_export TO install_definer;
GRANT USAGE ON SEQUENCE install.final_export_id_seq TO install_definer;
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON install.decommission FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON install.final_export FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.decommission FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.final_export FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();

-- The root business unit, which the final exports cover.
GRANT USAGE ON SCHEMA iam TO install_definer;
GRANT SELECT (id, parent_id) ON iam.bu TO install_definer;

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

-- fairctl uninstall: the event; the state is left as it is.
CREATE FUNCTION install.record_uninstall(kept jsonb, operator text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i install.installation;
BEGIN
  IF btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'install: an uninstall names its operator' USING ERRCODE = 'PF035', HINT = 'operator';
  END IF;
  IF kept IS NULL OR jsonb_typeof(kept) <> 'array' OR octet_length(kept::text) > 16384 THEN
    RAISE EXCEPTION 'install: what an uninstall kept is a list' USING ERRCODE = 'PF035', HINT = 'invalid';
  END IF;
  PERFORM install.refuse_secrets('uninstall record', kept);
  SELECT * INTO i FROM install.installation;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no installation is recorded' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  IF i.state = 'installing' THEN
    RAISE EXCEPTION 'install: the install is unfinished (fairctl install remove)' USING ERRCODE = 'PF035', HINT = 'installing';
  END IF;
  PERFORM install.emit('install.uninstalled', operator, 'installation:' || i.installation_id::text,
    jsonb_build_object('kept', (SELECT coalesce(string_agg(k->>'what', ', ' ORDER BY ord), '') FROM jsonb_array_elements(kept) WITH ORDINALITY AS x(k, ord)),
      'state', (SELECT state FROM install.installation)));
  RETURN (SELECT state FROM install.installation);
END $$;

-- fairctl decommission export: the installation decommissions.
CREATE FUNCTION install.decommission_start(reason text, operator text) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i install.installation;
  d install.decommission;
BEGIN
  IF btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'install: decommissioning names its operator' USING ERRCODE = 'PF035', HINT = 'operator';
  END IF;
  SELECT * INTO i FROM install.installation FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no installation is recorded' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  SELECT * INTO d FROM install.decommission;
  IF FOUND AND i.state = 'decommissioning' THEN
    RETURN d.started_at;
  END IF;
  IF i.state NOT IN ('open', 'closed') THEN
    RAISE EXCEPTION 'install: an installation that is % cannot decommission', i.state USING ERRCODE = 'PF035', HINT = 'state_move';
  END IF;
  PERFORM install.refuse_secrets('decommissioning reason', to_jsonb(coalesce(reason, '')));
  PERFORM install.set_state('decommissioning', coalesce(nullif(btrim(reason), ''), 'decommissioning'), operator);
  INSERT INTO install.decommission (operator, reason) VALUES (btrim(operator), nullif(btrim(reason), '')) RETURNING * INTO d;
  PERFORM install.emit('install.decommission_started', operator, 'installation:' || i.installation_id::text,
    jsonb_build_object('previous_state', i.state, 'reason', coalesce(left(nullif(btrim(reason), ''), 500), '')));
  RETURN d.started_at;
END $$;

-- A final export fairctl took and verified.
CREATE FUNCTION install.record_final_export(kind text, file text, sha256 text, size bigint, detail jsonb, operator text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i  install.installation;
  id bigint;
BEGIN
  SELECT * INTO i FROM install.installation;
  IF NOT FOUND OR i.state <> 'decommissioning' THEN
    RAISE EXCEPTION 'install: final exports are recorded while decommissioning' USING ERRCODE = 'PF035', HINT = 'not_decommissioning';
  END IF;
  PERFORM install.refuse_secrets('final export', coalesce(detail, '{}'::jsonb) || jsonb_build_object('file', file));
  INSERT INTO install.final_export (kind, file, sha256, size, detail, operator)
  VALUES (record_final_export.kind, record_final_export.file, record_final_export.sha256, record_final_export.size,
    coalesce(record_final_export.detail, '{}'::jsonb), btrim(record_final_export.operator))
  RETURNING install.final_export.id INTO id;
  PERFORM install.emit('install.final_export_recorded', operator, 'final_export:' || kind,
    jsonb_build_object('kind', kind, 'file', file, 'sha256', sha256, 'size', size::text));
  RETURN id;
END $$;

-- The installation, its decommissioning and the latest final export of
-- each kind.
CREATE FUNCTION install.decommission_status() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object(
    'installation', (SELECT jsonb_build_object('installation_id', i.installation_id, 'customer_id', i.customer_id, 'mode', i.mode,
                       'state', i.state, 'since', i.since) FROM install.installation i),
    'root_bu', (SELECT b.id FROM iam.bu b WHERE b.parent_id IS NULL),
    'decommission', (SELECT jsonb_build_object('started_at', d.started_at, 'operator', d.operator, 'reason', d.reason) FROM install.decommission d),
    'exports', coalesce((SELECT jsonb_agg(jsonb_build_object('kind', x.kind, 'file', x.file, 'sha256', x.sha256, 'size', x.size,
                          'detail', x.detail, 'verified_at', x.verified_at) ORDER BY x.kind)
                        FROM (SELECT DISTINCT ON (f.kind) f.* FROM install.final_export f ORDER BY f.kind, f.id DESC) x), '[]'::jsonb));
$$;

REVOKE ALL ON FUNCTION install.record_uninstall(jsonb, text), install.decommission_start(text, text),
  install.record_final_export(text, text, text, bigint, jsonb, text), install.decommission_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.record_uninstall(jsonb, text), install.decommission_start(text, text),
  install.record_final_export(text, text, text, bigint, jsonb, text), install.decommission_status() TO app_migrator;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;

-- The audit side --------------------------------------------------------

GRANT EXECUTE ON FUNCTION iam.installer_user() TO audit_definer;

SET ROLE audit_definer;

-- The whole trail's evidence export at decommissioning: every business
-- unit, no filter, requested by the installer.
CREATE FUNCTION audit.final_export_request(reason text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  id uuid;
BEGIN
  IF install.state() <> 'decommissioning' THEN
    RAISE EXCEPTION 'audit: the whole trail is exported this way only while decommissioning' USING ERRCODE = 'PF003';
  END IF;
  IF reason IS NULL OR btrim(reason) = '' OR char_length(reason) > 1000 THEN
    RAISE EXCEPTION 'audit: a reason of 1 to 1000 characters is required' USING ERRCODE = 'PF004';
  END IF;
  INSERT INTO audit.export (requested_by, filter, format, reason, scope_bus)
  VALUES (iam.installer_user(), '{}'::jsonb, 'jsonl', btrim(reason), ARRAY(SELECT b.id FROM iam.bu b ORDER BY b.id))
  RETURNING audit.export.id INTO id;
  RETURN id;
END $$;

-- The final run's candidates: every closed, unarchived segment with
-- records, whatever its age, oldest first.
CREATE FUNCTION audit.archive_final_candidates(n integer)
RETURNS TABLE (segment bigint, seq_from bigint, seq_to bigint, newest timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF install.state() <> 'decommissioning' THEN
    RAISE EXCEPTION 'audit: the final archive runs only while decommissioning' USING ERRCODE = 'PF003';
  END IF;
  RETURN QUERY SELECT c.segment, c.seq_from, c.seq_to, m.newest
  FROM audit.checkpoint c
  CROSS JOIN LATERAL (SELECT max(r.event_time) AS newest FROM audit.record r WHERE r.seq BETWEEN c.seq_from AND c.seq_to) m
  WHERE c.seq_to >= c.seq_from
    AND NOT EXISTS (SELECT 1 FROM audit.archive a WHERE a.segment = c.segment)
    AND m.newest IS NOT NULL
  ORDER BY c.segment
  LIMIT least(greatest(coalesce(n, 10), 1), 1000);
END $$;

-- What is left in the database: events not yet sequenced, records not
-- archived, active legal holds.
CREATE FUNCTION audit.final_state(OUT intake bigint, OUT online bigint, OUT holds bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT (SELECT count(*) FROM audit.intake), (SELECT count(*) FROM audit.record), (SELECT count(*) FROM audit.hold h WHERE h.released_at IS NULL);
$$;

-- The live archives with their locks and holds (what the decommissioning
-- record lists as kept).
CREATE FUNCTION audit.final_archives()
RETURNS TABLE (segment bigint, object_key text, version_id text, digest bytea, record_count bigint, destroy_after timestamptz, legal_hold boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT a.segment, a.object_key, a.version_id, a.digest, a.record_count, a.destroy_after, a.legal_hold
  FROM audit.archive a WHERE a.destroyed_at IS NULL ORDER BY a.segment;
$$;

REVOKE ALL ON FUNCTION audit.final_export_request(text), audit.archive_final_candidates(integer), audit.final_state(),
  audit.final_archives() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.final_export_request(text), audit.archive_final_candidates(integer), audit.final_state(),
  audit.final_archives() TO app_audit;
RESET ROLE;
SET LOCAL ROLE fair_owner;
