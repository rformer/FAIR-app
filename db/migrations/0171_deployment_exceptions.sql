-- F-014 T-16 (F-014-AC-19, AC-20; design §3.7, §3.8, §5, D-OQ14): preflight
-- overrides as deployment exceptions.
--
--   * posture.deployment_exception: a second exception kind beside F-015's
--     setting exceptions (posture.exception is keyed by a setting). One row
--     per overridden preflight finding: the check, its source (drift: the
--     scanner's catalog; preflight: a preflight-only check), the subject,
--     the finding as the report gave it, the reason, the operator's stated
--     name, owner and approver (iam.installer_user() at install; the
--     requester and the second approver on renewal), created, expires
--     (now + exception.max_duration), renewed_from, state and a row MAC
--     signed only inside the posture functions (as 0035).
--   * Rules (PF036, every role): identity and times never change; the state
--     moves active -> expired | renewed | superseded, expired -> renewed |
--     superseded; rows are never deleted or truncated.
--   * posture.add_deployment_exception (app_migrator, i.e. fairctl, only):
--     refused in SaaS (no override at all, OQ4), for a finding on the hard
--     floor (or one that does not say it is not), for a finding not
--     assessed, and for anything that looks secret. Recording the same
--     preflight run's finding again returns the same exception (resume); a
--     finding an active exception already covers returns that exception; a
--     new one supersedes an expired one of the same check and subject.
--     Event posture.deployment_exception_created (high).
--   * Renewal only in the application, with dual approval (approval kind
--     deployment_exception.renew: the requester holds settings.change, the
--     approver another holder of settings.approve), at most
--     exception.max_duration again; while active, or after expiry while the
--     check is not shown to pass (ADR-006 amendment 2). Event
--     posture.deployment_exception_renewed (high).
--   * Expiry (posture.expire_deployment_exceptions, the posture service's
--     revert loop): the exception is marked expired and its re-check
--     requested (recheck_requested_at); the scanner's next run assesses it.
--     posture.deployment_exception_recheck: pending (no scanner run of the
--     check since), passed, failing (the scanner still reports the finding),
--     unverified (Kubernetes access not granted, or a preflight-only check
--     the scanner does not run: the next preflight re-checks it). A failing
--     re-check opens the high drift finding deployment_exception_expired;
--     posture.expired_deployment_exceptions() lists every expired exception
--     with blocks = the re-check has not passed, for fairctl upgrade (T-28).
--     Event posture.deployment_exception_expired (high).
--   * Notices at 14, 7 and 1 days (posture.deployment_exception_notices,
--     F-009 kind deployment_exception.expiring), as for setting exceptions.
--   * Drift: row MACs of deployment exceptions join posture.mac_mismatches()
--     ("deployment_exception:<id>", reported as row_mac_mismatch).

INSERT INTO iam.approval_kind (kind, approve_permission, description) VALUES
  ('deployment_exception.renew', 'settings.approve', 'Renew a deployment exception (a preflight override) (F-014 AC-20)');

CREATE TABLE posture.deployment_exception (
  id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  check_id             text        NOT NULL CHECK (check_id ~ '^[a-z][a-z0-9_]{0,63}$'),
  check_source         text        NOT NULL CHECK (check_source IN ('drift', 'preflight')),
  subject              text        NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 512),
  finding              jsonb       NOT NULL CHECK (jsonb_typeof(finding) = 'object' AND octet_length(finding::text) <= 32768),
  severity             text        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  controls             text[]      NOT NULL DEFAULT '{}',
  reason               text        NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 1 AND 2000),
  operator             text        CHECK (operator IS NULL OR char_length(btrim(operator)) BETWEEN 1 AND 200),
  preflight_run        uuid,
  release              text        CHECK (release IS NULL OR char_length(release) BETWEEN 1 AND 100),
  owner_id             uuid        NOT NULL REFERENCES iam.app_user (id),
  approved_by          uuid        NOT NULL REFERENCES iam.app_user (id),
  created_at           timestamptz NOT NULL DEFAULT now(),
  expires_at           timestamptz NOT NULL,
  renewed_from         uuid        REFERENCES posture.deployment_exception (id),
  state                text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'expired', 'renewed', 'superseded')),
  recheck_requested_at timestamptz,
  mac_key_id           text        REFERENCES posture.mac_key (key_id),
  row_mac              bytea,
  CHECK (expires_at > created_at),
  CHECK (state <> 'active' OR recheck_requested_at IS NULL),
  CHECK (state <> 'expired' OR recheck_requested_at IS NOT NULL)
);
CREATE UNIQUE INDEX deployment_exception_run ON posture.deployment_exception (preflight_run, check_id, subject) WHERE preflight_run IS NOT NULL;
CREATE UNIQUE INDEX deployment_exception_active ON posture.deployment_exception (check_id, subject) WHERE state = 'active';

CREATE TABLE posture.deployment_renewal (
  id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  exception_id         uuid        NOT NULL REFERENCES posture.deployment_exception (id),
  justification        text        NOT NULL CHECK (char_length(btrim(justification)) BETWEEN 1 AND 2000),
  exception_ttl        text,
  requested_by         uuid        NOT NULL REFERENCES iam.app_user (id),
  approval_request_id  uuid        NOT NULL,
  state                text        NOT NULL DEFAULT 'pending_approval' CHECK (state IN ('pending_approval', 'applied')),
  new_exception_id     uuid        REFERENCES posture.deployment_exception (id),
  created_at           timestamptz NOT NULL DEFAULT now(),
  applied_at           timestamptz,
  CHECK ((state = 'applied') = (new_exception_id IS NOT NULL AND applied_at IS NOT NULL))
);

CREATE TABLE posture.deployment_exception_notice (
  exception_id  uuid        NOT NULL REFERENCES posture.deployment_exception (id),
  days_before   integer     NOT NULL CHECK (days_before IN (14, 7, 1)),
  recorded_at   timestamptz NOT NULL DEFAULT now(),
  sent          boolean     NOT NULL,
  PRIMARY KEY (exception_id, days_before)
);

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['deployment_exception', 'deployment_renewal', 'deployment_exception_notice'] LOOP
    EXECUTE format('REVOKE ALL ON posture.%I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE posture.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE posture.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY definer_only ON posture.%I TO posture_definer USING (true) WITH CHECK (true)', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE ON posture.deployment_exception, posture.deployment_renewal, posture.deployment_exception_notice TO posture_definer;

-- Rules (PF036), for every role: what was excepted, by whom, and until when
-- never changes; only the state (along the allowed moves), the re-check
-- request (once) and the MAC do.
CREATE FUNCTION posture.deployment_exception_rules() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'posture: deployment exceptions are never deleted' USING ERRCODE = 'PF036', HINT = 'immutable';
  END IF;
  IF (to_jsonb(NEW) - ARRAY['state', 'recheck_requested_at', 'mac_key_id', 'row_mac'])
     IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state', 'recheck_requested_at', 'mac_key_id', 'row_mac']) THEN
    RAISE EXCEPTION 'posture: a deployment exception keeps what was excepted and until when' USING ERRCODE = 'PF036', HINT = 'immutable';
  END IF;
  IF OLD.recheck_requested_at IS NOT NULL AND NEW.recheck_requested_at IS DISTINCT FROM OLD.recheck_requested_at THEN
    RAISE EXCEPTION 'posture: a re-check request is recorded once' USING ERRCODE = 'PF036', HINT = 'immutable';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND (OLD.state, NEW.state) NOT IN (
       ('active', 'expired'), ('active', 'renewed'), ('active', 'superseded'), ('expired', 'renewed'), ('expired', 'superseded')) THEN
    RAISE EXCEPTION 'posture: a deployment exception cannot move from % to %', OLD.state, NEW.state USING ERRCODE = 'PF036', HINT = 'state_move';
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION posture.deployment_exception_no_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RAISE EXCEPTION 'posture: deployment exceptions are never truncated' USING ERRCODE = 'PF036', HINT = 'immutable';
END $$;

CREATE TRIGGER rules BEFORE UPDATE OR DELETE ON posture.deployment_exception
  FOR EACH ROW EXECUTE FUNCTION posture.deployment_exception_rules();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON posture.deployment_exception
  FOR EACH STATEMENT EXECUTE FUNCTION posture.deployment_exception_no_truncate();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON posture.deployment_renewal
  FOR EACH STATEMENT EXECUTE FUNCTION posture.deployment_exception_no_truncate();
CREATE TRIGGER no_delete BEFORE DELETE ON posture.deployment_renewal
  FOR EACH ROW EXECUTE FUNCTION posture.deployment_exception_rules();
REVOKE ALL ON FUNCTION posture.deployment_exception_rules(), posture.deployment_exception_no_truncate() FROM PUBLIC;

-- What the posture functions need beyond their schema.
GRANT EXECUTE ON FUNCTION iam.installer_user() TO posture_definer;
GRANT INSERT ON iam.event_outbox TO posture_definer;
GRANT USAGE ON SEQUENCE iam.event_outbox_id_seq TO posture_definer;
SET ROLE audit_definer;
GRANT EXECUTE ON FUNCTION audit.looks_secret(text) TO posture_definer;
RESET ROLE;
SET LOCAL ROLE fair_owner;

-- The installation's recorded mode (NULL before it is recorded), for the
-- SaaS refusal; and the preflight runs, for the Posture page.
GRANT USAGE ON SCHEMA install TO posture_definer;
GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

CREATE FUNCTION install.mode() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT mode FROM install.installation;
$$;

CREATE FUNCTION install.preflight_runs(max_rows integer DEFAULT 20)
RETURNS TABLE (run_id uuid, release text, purpose text, started_at timestamptz, finished_at timestamptz, result text, digest text,
               recorded_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT p.run_id, p.release, p.purpose, p.started_at, p.finished_at, p.result, p.digest, p.recorded_at
  FROM install.preflight p ORDER BY p.finished_at DESC, p.run_id LIMIT least(greatest(coalesce(max_rows, 20), 1), 200);
$$;

REVOKE ALL ON FUNCTION install.mode(), install.preflight_runs(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.mode() TO posture_definer;
GRANT EXECUTE ON FUNCTION install.preflight_runs(integer) TO app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;

GRANT CREATE ON SCHEMA posture TO posture_definer;
SET ROLE posture_definer;

-- The row MAC (as 0035): computed only when the writer is posture_definer;
-- a row whose MAC is wrong keeps it through later posture updates.
CREATE FUNCTION posture.deployment_exception_mac_input(d posture.deployment_exception) RETURNS bytea
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT convert_to(jsonb_build_array('deployment_exception', d.id, d.check_id, d.check_source, d.subject, d.finding, d.severity,
    to_jsonb(d.controls), d.reason, d.operator, d.preflight_run, d.release, d.owner_id, d.approved_by, extract(epoch FROM d.created_at),
    extract(epoch FROM d.expires_at), d.renewed_from, d.state, extract(epoch FROM d.recheck_requested_at))::text, 'UTF8');
$$;

CREATE FUNCTION posture.deployment_exception_set_mac() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  k posture.mac_key;
BEGIN
  IF current_user <> 'posture_definer' THEN
    RETURN NEW; -- not a posture function: keep the old MAC, so drift sees the edit
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.row_mac IS NOT NULL THEN
    SELECT * INTO k FROM posture.mac_key WHERE key_id = OLD.mac_key_id;
    IF NOT FOUND OR OLD.row_mac <> authz.hmac(posture.deployment_exception_mac_input(OLD), k.secret, 'sha256') THEN
      NEW.mac_key_id := OLD.mac_key_id;
      NEW.row_mac := OLD.row_mac;
      RETURN NEW;
    END IF;
  END IF;
  SELECT * INTO k FROM posture.mac_key WHERE retired_at IS NULL ORDER BY created_at DESC, key_id LIMIT 1;
  IF NOT FOUND THEN
    IF TG_OP = 'INSERT' THEN
      RAISE EXCEPTION 'no active posture MAC key (install one with posture.add_mac_key)' USING ERRCODE = 'PF006';
    END IF;
    NEW.mac_key_id := NULL;
    NEW.row_mac := NULL;
    RETURN NEW;
  END IF;
  NEW.mac_key_id := k.key_id;
  NEW.row_mac := authz.hmac(posture.deployment_exception_mac_input(NEW), k.secret, 'sha256');
  RETURN NEW;
END $$;

RESET ROLE;
SET LOCAL ROLE fair_owner;
CREATE TRIGGER deployment_exception_mac BEFORE INSERT OR UPDATE ON posture.deployment_exception
  FOR EACH ROW EXECUTE FUNCTION posture.deployment_exception_set_mac();
SET ROLE posture_definer;

-- The re-check of an expired exception (NULL while it is not expired).
CREATE FUNCTION posture.deployment_exception_recheck(d posture.deployment_exception) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE
    WHEN d.state <> 'expired' THEN NULL
    WHEN d.check_source = 'preflight' THEN 'unverified'
    WHEN (SELECT s.state FROM posture.k8s_access_status() s) IS DISTINCT FROM 'granted' THEN 'unverified'
    WHEN NOT EXISTS (SELECT 1 FROM posture.scanner_report r
                     WHERE r.started_at >= d.recheck_requested_at AND d.check_id = ANY (r.checks_run)
                       AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(r.check_errors) x WHERE x ->> 'check_id' = d.check_id)) THEN 'pending'
    WHEN EXISTS (SELECT 1 FROM posture.drift_finding f
                 WHERE f.kind = 'deployment' AND f.check_id = d.check_id AND f.subject = d.subject AND f.status <> 'resolved') THEN 'failing'
    ELSE 'passed'
  END;
$$;

-- A preflight override, recorded by fairctl (as app_migrator) once the
-- database exists (design §3.8). Returns the exception covering it.
CREATE FUNCTION posture.add_deployment_exception(chk text, source text, subj text, fnd jsonb, why text, operator_name text,
  run_id uuid, rel text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d     posture.deployment_exception;
  inst  uuid;
  newid uuid;
  sev   text;
  ctl   text[];
BEGIN
  IF posture.deployment_mode() = 'saas' OR install.mode() = 'saas' THEN
    RAISE EXCEPTION 'SaaS allows no preflight override' USING ERRCODE = 'PF036', HINT = 'saas';
  END IF;
  IF btrim(coalesce(operator_name, '')) = '' THEN
    RAISE EXCEPTION 'an override names its operator' USING ERRCODE = 'PF036', HINT = 'operator';
  END IF;
  IF btrim(coalesce(why, '')) = '' THEN
    RAISE EXCEPTION 'an override needs a reason' USING ERRCODE = 'PF036', HINT = 'reason';
  END IF;
  IF fnd IS NULL OR jsonb_typeof(fnd) <> 'object' OR fnd ->> 'subject' IS DISTINCT FROM subj
     OR jsonb_typeof(fnd -> 'hard_floor') IS DISTINCT FROM 'boolean' THEN
    RAISE EXCEPTION 'an override names a failed finding of its check and subject' USING ERRCODE = 'PF036', HINT = 'finding';
  END IF;
  IF (fnd -> 'hard_floor')::boolean THEN
    RAISE EXCEPTION '% on % is on the hard floor: no override', chk, subj USING ERRCODE = 'PF036', HINT = 'hard_floor';
  END IF;
  IF coalesce((fnd ->> 'not_assessed')::boolean, false) THEN
    RAISE EXCEPTION '% on % was not assessed: nothing to override', chk, subj USING ERRCODE = 'PF036', HINT = 'not_assessed';
  END IF;
  IF audit.looks_secret(fnd::text) OR audit.looks_secret(why) OR audit.looks_secret(subj) OR audit.looks_secret(operator_name) THEN
    RAISE EXCEPTION 'an override carries a value that looks like a secret' USING ERRCODE = 'PF036', HINT = 'secret';
  END IF;
  sev := coalesce(fnd ->> 'severity', 'high');
  IF sev NOT IN ('low', 'medium', 'high', 'critical') THEN
    RAISE EXCEPTION 'severity % is not one of low, medium, high, critical', sev USING ERRCODE = 'PF036', HINT = 'finding';
  END IF;
  ctl := ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(fnd -> 'controls') = 'array' THEN fnd -> 'controls' ELSE '[]' END));

  -- The same run's finding again (fairctl install -resume).
  SELECT * INTO d FROM posture.deployment_exception x WHERE x.preflight_run = run_id AND x.check_id = chk AND x.subject = subj;
  IF FOUND THEN
    RETURN d.id;
  END IF;
  -- Still covered by an active exception: that one stands, until its expiry.
  SELECT * INTO d FROM posture.deployment_exception x WHERE x.check_id = chk AND x.subject = subj AND x.state = 'active';
  IF FOUND THEN
    RETURN d.id;
  END IF;

  inst := iam.installer_user();
  INSERT INTO posture.deployment_exception AS x (check_id, check_source, subject, finding, severity, controls, reason, operator,
    preflight_run, release, owner_id, approved_by, expires_at)
  VALUES (chk, source, subj, fnd, sev, ctl, btrim(why), btrim(operator_name), run_id, nullif(btrim(coalesce(rel, '')), ''),
    inst, inst, now() + posture.exception_duration(NULL))
  RETURNING x.* INTO d;
  newid := d.id;
  UPDATE posture.deployment_exception x SET state = 'superseded'
  WHERE x.check_id = chk AND x.subject = subj AND x.state = 'expired' AND x.id <> newid;
  INSERT INTO iam.event_outbox (topic, payload) VALUES ('audit', jsonb_build_object('type', 'posture.deployment_exception_created',
    'severity', 'high', 'actor', 'operator:' || btrim(operator_name), 'target', 'deployment_exception:' || d.id,
    'reason', d.reason,
    'attributes', jsonb_build_object('exception_id', d.id, 'check_id', d.check_id, 'subject', d.subject, 'finding_severity', d.severity,
      'preflight_run', coalesce(d.preflight_run::text, ''), 'release', coalesce(d.release, ''), 'owner', d.owner_id,
      'approved_by', d.approved_by, 'expires_at', d.expires_at)));
  RETURN newid;
END $$;

-- Every deployment exception, active first (the Posture page, the API).
CREATE FUNCTION posture.deployment_exceptions_view()
RETURNS TABLE (exception_id uuid, check_id text, check_source text, subject text, severity text, controls text[], finding jsonb,
               reason text, operator text, preflight_run uuid, release text, owner_id uuid, approved_by uuid, created_at timestamptz,
               expires_at timestamptz, renewed_from uuid, state text, recheck_requested_at timestamptz, recheck text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT d.id, d.check_id, d.check_source, d.subject, d.severity, d.controls, d.finding, d.reason, d.operator, d.preflight_run, d.release,
         d.owner_id, d.approved_by, d.created_at, d.expires_at, d.renewed_from, d.state, d.recheck_requested_at,
         posture.deployment_exception_recheck(d)
  FROM posture.deployment_exception d
  ORDER BY (d.state = 'active') DESC, (d.state = 'expired') DESC, d.expires_at, d.id;
$$;

-- Expired exceptions with their re-check; blocks unless it passed
-- (fairctl upgrade refuses while one blocks, T-28).
CREATE FUNCTION posture.expired_deployment_exceptions()
RETURNS TABLE (exception_id uuid, check_id text, subject text, expires_at timestamptz, recheck text, blocks boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT x.id, x.check_id, x.subject, x.expires_at, x.recheck, x.recheck IS DISTINCT FROM 'passed'
  FROM (SELECT d.*, posture.deployment_exception_recheck(d) AS recheck FROM posture.deployment_exception d WHERE d.state = 'expired') x
  ORDER BY x.expires_at, x.id;
$$;

-- Marks the exceptions past their expiry expired and requests their
-- re-check (the scanner's next run assesses it). Returns those expired now.
CREATE FUNCTION posture.expire_deployment_exceptions()
RETURNS TABLE (exception_id uuid, check_id text, subject text, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d posture.deployment_exception;
BEGIN
  FOR d IN SELECT * FROM posture.deployment_exception x WHERE x.state = 'active' AND x.expires_at <= now()
           ORDER BY x.expires_at, x.id FOR UPDATE SKIP LOCKED LOOP
    UPDATE posture.deployment_exception x SET state = 'expired', recheck_requested_at = now() WHERE x.id = d.id;
    INSERT INTO iam.event_outbox (topic, payload) VALUES ('audit', jsonb_build_object('type', 'posture.deployment_exception_expired',
      'severity', 'high', 'actor', 'system:posture', 'target', 'deployment_exception:' || d.id,
      'attributes', jsonb_build_object('exception_id', d.id, 'check_id', d.check_id, 'subject', d.subject, 'expires_at', d.expires_at,
        'recheck_requested_at', now())));
    exception_id := d.id; check_id := d.check_id; subject := d.subject; expires_at := d.expires_at;
    RETURN NEXT;
  END LOOP;
END $$;

-- Requests renewal as the signed-context user (settings.change at the
-- root), with a new justification; opens the dual approval.
CREATE FUNCTION posture.request_deployment_renewal(exception_id uuid, justification text, exception_ttl text DEFAULT NULL,
  OUT renewal_id uuid, OUT approval_request_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d     posture.deployment_exception;
  actor uuid;
BEGIN
  SELECT * INTO d FROM posture.deployment_exception x WHERE x.id = request_deployment_renewal.exception_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deployment exception % does not exist', exception_id USING ERRCODE = 'PF003';
  END IF;
  actor := posture.change_actor(NULL);
  IF NOT (d.state = 'active' OR (d.state = 'expired' AND posture.deployment_exception_recheck(d) IS DISTINCT FROM 'passed')) THEN
    RAISE EXCEPTION 'deployment exception % can no longer be renewed (%)', exception_id, d.state USING ERRCODE = 'PF003';
  END IF;
  IF btrim(coalesce(justification, '')) = '' THEN
    RAISE EXCEPTION 'a renewal needs a new written justification' USING ERRCODE = 'PF002';
  END IF;
  IF audit.looks_secret(justification) THEN
    RAISE EXCEPTION 'the justification looks like a secret' USING ERRCODE = 'PF004';
  END IF;
  PERFORM posture.check_exception_ttl(exception_ttl);
  renewal_id := gen_random_uuid();
  approval_request_id := iam.request_approval('deployment_exception.renew', 'posture.deployment_renewal:' || renewal_id, justification,
    jsonb_build_object('exception_id', d.id, 'check_id', d.check_id, 'subject', d.subject, 'expires_at', d.expires_at, 'state', d.state,
                       'exception_duration', coalesce(exception_ttl, posture.current_value('exception.max_duration', NULL) #>> '{}')),
    NULL);
  INSERT INTO posture.deployment_renewal (id, exception_id, justification, exception_ttl, requested_by, approval_request_id)
  VALUES (renewal_id, d.id, btrim(justification), request_deployment_renewal.exception_ttl, actor, approval_request_id);
END $$;

-- Applies the latest pending, approved renewal of an exception, as a
-- holder of settings.change: a new exception linked to the old one, which
-- becomes renewed. Returns the new exception.
CREATE FUNCTION posture.apply_deployment_renewal(exception_id uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r posture.deployment_renewal;
  d posture.deployment_exception;
  n posture.deployment_exception;
  a jsonb;
BEGIN
  PERFORM posture.change_actor(NULL);
  SELECT * INTO d FROM posture.deployment_exception x WHERE x.id = apply_deployment_renewal.exception_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deployment exception % does not exist', exception_id USING ERRCODE = 'PF003';
  END IF;
  SELECT * INTO r FROM posture.deployment_renewal x WHERE x.exception_id = d.id AND x.state = 'pending_approval'
  ORDER BY x.created_at DESC, x.id LIMIT 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deployment exception % has no pending renewal', exception_id USING ERRCODE = 'PF003';
  END IF;
  IF NOT (d.state = 'active' OR (d.state = 'expired' AND posture.deployment_exception_recheck(d) IS DISTINCT FROM 'passed')) THEN
    RAISE EXCEPTION 'deployment exception % can no longer be renewed (%)', d.id, d.state USING ERRCODE = 'PF003';
  END IF;
  a := iam.consume_approval(r.approval_request_id, 'deployment_exception.renew', 'posture.deployment_renewal:' || r.id);
  UPDATE posture.deployment_exception x SET state = 'renewed' WHERE x.id = d.id;
  INSERT INTO posture.deployment_exception AS x (check_id, check_source, subject, finding, severity, controls, reason, operator,
    preflight_run, release, owner_id, approved_by, expires_at, renewed_from)
  VALUES (d.check_id, d.check_source, d.subject, d.finding, d.severity, d.controls, r.justification, NULL, NULL, NULL,
    r.requested_by, (a ->> 'decided_by')::uuid, now() + posture.exception_duration(r.exception_ttl), d.id)
  RETURNING x.* INTO n;
  UPDATE posture.deployment_renewal x SET state = 'applied', new_exception_id = n.id, applied_at = now() WHERE x.id = r.id;
  INSERT INTO iam.event_outbox (topic, payload) VALUES ('audit', jsonb_build_object('type', 'posture.deployment_exception_renewed',
    'severity', 'high', 'actor', n.approved_by, 'target', 'deployment_exception:' || n.id, 'reason', r.justification,
    'attributes', jsonb_build_object('exception_id', n.id, 'renewed_from', d.id, 'renewal_id', r.id, 'check_id', n.check_id,
      'subject', n.subject, 'owner', n.owner_id, 'approved_by', n.approved_by, 'expires_at', n.expires_at)));
  RETURN n.id;
END $$;

-- The 14-, 7- and 1-day notices that are due, once each (as setting
-- exceptions, 0021): to the owner and the holders of settings.approve.
CREATE FUNCTION posture.deployment_exception_notices()
RETURNS TABLE (exception_id uuid, days_before integer, check_id text, subject text, owner_id uuid, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d       posture.deployment_exception;
  crossed integer[];
  nearest integer;
BEGIN
  FOR d IN SELECT * FROM posture.deployment_exception x WHERE x.state = 'active' AND x.expires_at > now()
           ORDER BY x.expires_at FOR UPDATE SKIP LOCKED LOOP
    crossed := ARRAY(SELECT t FROM unnest(ARRAY[14, 7, 1]) t
                     WHERE d.expires_at - make_interval(days => t) <= now()
                       AND NOT EXISTS (SELECT 1 FROM posture.deployment_exception_notice n WHERE n.exception_id = d.id AND n.days_before = t));
    IF cardinality(crossed) = 0 THEN
      CONTINUE;
    END IF;
    nearest := (SELECT min(t) FROM unnest(crossed) t);
    INSERT INTO posture.deployment_exception_notice (exception_id, days_before, sent)
    SELECT d.id, t, t = nearest FROM unnest(crossed) t;
    INSERT INTO posture.notice_outbox (kind, recipients, payload) VALUES ('deployment_exception.expiring',
      jsonb_build_object('users', jsonb_build_array(d.owner_id), 'permission_holders', 'settings.approve'),
      jsonb_build_object('exception_id', d.id, 'key', d.check_id || ': ' || d.subject, 'check_id', d.check_id, 'subject', d.subject,
                         'days_before', nearest, 'expires_at', d.expires_at));
    exception_id := d.id; days_before := nearest; check_id := d.check_id; subject := d.subject; owner_id := d.owner_id;
    expires_at := d.expires_at;
    RETURN NEXT;
  END LOOP;
END $$;

-- Row MACs of deployment exceptions join check 1 (0035).
CREATE OR REPLACE FUNCTION posture.mac_mismatches() RETURNS TABLE (key text, bu_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT x.key, x.bu_id FROM (
    SELECT s.key, s.bu_id FROM posture.setting_value s
    LEFT JOIN posture.mac_key m ON m.key_id = s.mac_key_id
    WHERE m.key_id IS NULL
       OR s.row_mac <> authz.hmac(convert_to(jsonb_build_array(s.key, s.bu_id, s.value, s.source, s.change_id, s.exception_id)::text, 'UTF8'), m.secret, 'sha256')
    UNION ALL
    SELECT 'overlay:' || o.key, NULL::uuid FROM posture.overlay_value o
    LEFT JOIN posture.mac_key m ON m.key_id = o.mac_key_id
    WHERE m.key_id IS NULL
       OR o.row_mac <> authz.hmac(convert_to(jsonb_build_array('overlay:' || o.key, NULL::uuid, o.value, o.source, o.change_id, o.exception_id)::text, 'UTF8'), m.secret, 'sha256')
    UNION ALL
    SELECT 'exception:' || e.id, e.bu_id FROM posture.exception e
    LEFT JOIN posture.mac_key m ON m.key_id = e.mac_key_id
    WHERE m.key_id IS NULL OR e.row_mac IS NULL
       OR e.row_mac <> authz.hmac(posture.exception_mac_input(e), m.secret, 'sha256')
    UNION ALL
    SELECT 'deployment_exception:' || d.id, NULL::uuid FROM posture.deployment_exception d
    LEFT JOIN posture.mac_key m ON m.key_id = d.mac_key_id
    WHERE m.key_id IS NULL OR d.row_mac IS NULL
       OR d.row_mac <> authz.hmac(posture.deployment_exception_mac_input(d), m.secret, 'sha256')
  ) x
  ORDER BY x.key, x.bu_id NULLS FIRST;
$$;

-- Checks 1-3 and the expiry against the trail (0083), with deployment
-- exceptions: their MACs, and deployment_exception_expired for an expired
-- exception whose check the scanner still reports failing.
CREATE OR REPLACE FUNCTION posture.drift_scan(revert_grace interval DEFAULT interval '1 minute')
RETURNS TABLE (check_id text, severity text, controls text[], subject text, detail jsonb, remediation text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH ap AS (
    SELECT a.profile_id, a.version, p.family FROM posture.active_profile a
    JOIN posture.profile p ON p.id = a.profile_id AND p.version = a.version),
  vals AS (
    SELECT s.key, s.bu_id, s.value, s.source, pv.bound, ap.family,
           posture.below_floor(d, ap.family, s.value) AS below_floor,
           posture.compare(d, s.value, pv.bound) < 0 AS weaker,
           s.source = 'exception' AND EXISTS (
             SELECT 1 FROM posture.exception e
             WHERE e.id = s.exception_id AND e.key = s.key AND e.bu_id IS NOT DISTINCT FROM s.bu_id AND NOT e.overlay
               AND e.state IN ('active', 'revert_failed') AND e.value = s.value) AS covered
    FROM posture.setting_value s
    JOIN posture.setting_def d ON d.key = s.key
    CROSS JOIN ap
    JOIN posture.profile_value pv ON pv.profile_id = ap.profile_id AND pv.version = ap.version AND pv.key = s.key),
  ovals AS (
    SELECT o.key, o.value, posture.overlay_defaults() -> o.key AS bound, ap.family,
           posture.below_floor(d, ap.family, o.value) AS below_floor,
           posture.compare(d, o.value, posture.overlay_defaults() -> o.key) < 0 AS weaker,
           o.source = 'exception' AND EXISTS (
             SELECT 1 FROM posture.exception e
             WHERE e.id = o.exception_id AND e.key = o.key AND e.overlay
               AND e.state IN ('active', 'revert_failed') AND e.value = o.value) AS covered
    FROM posture.overlay_value o
    JOIN posture.setting_def d ON d.key = o.key
    CROSS JOIN ap),
  live AS (
    SELECT e.* FROM posture.exception e WHERE e.state IN ('active', 'revert_failed')),
  recorded AS (
    SELECT * FROM audit.exception_expiries(ARRAY(SELECT l.id::text FROM live l)))
  SELECT 'row_mac_mismatch', 'critical', ARRAY['CM-5', 'CM-6', 'SI-7'],
         CASE WHEN m.key LIKE 'overlay:%' OR m.key LIKE 'exception:%' OR m.key LIKE 'deployment_exception:%' THEN m.key
              ELSE posture.setting_subject(m.key, m.bu_id) END,
         jsonb_build_object('key', m.key, 'bu_id', m.bu_id),
         CASE WHEN m.key LIKE 'exception:%'
           THEN 'An exception record (its expiry, value, approver or state) was changed outside the posture service. Review the database audit log; treat the exception as untrusted and have it re-approved or revoked.'
           WHEN m.key LIKE 'deployment_exception:%'
           THEN 'A deployment exception record (its check, subject, expiry, approver or state) was changed outside the posture service. Review the database audit log; treat the override as untrusted and fix the deployment or renew the exception with dual approval.'
           ELSE 'The stored value was changed outside the posture service. Review the database audit log, then set the value again through the Posture page or API.' END
  FROM posture.mac_mismatches() m
  UNION ALL
  SELECT 'hard_floor_violation', 'critical', ARRAY['CM-6', 'CM-7'], posture.setting_subject(v.key, v.bu_id),
         jsonb_build_object('key', v.key, 'bu_id', v.bu_id, 'value', v.value, 'source', v.source, 'profile_family', v.family),
         'A value below the hard floor is in force. Set it back to at least the floor at once; no exception can cover it.'
  FROM vals v WHERE v.below_floor
  UNION ALL
  SELECT 'unapproved_deviation', 'high', ARRAY['CM-3', 'CM-6'], posture.setting_subject(v.key, v.bu_id),
         jsonb_build_object('key', v.key, 'bu_id', v.bu_id, 'value', v.value, 'bound', v.bound, 'source', v.source),
         'The value is weaker than the active profile allows and no approved exception covers it. Tighten it, or request an exception.'
  FROM vals v WHERE NOT v.below_floor AND v.weaker AND NOT v.covered
  UNION ALL
  SELECT 'hard_floor_violation', 'critical', ARRAY['CM-6', 'CM-7'], 'overlay:' || o.key,
         jsonb_build_object('key', o.key, 'overlay', true, 'value', o.value, 'profile_family', o.family),
         'A Restricted BU overlay value below the hard floor is in force. Set it back to at least the floor at once.'
  FROM ovals o WHERE o.below_floor
  UNION ALL
  SELECT 'unapproved_deviation', 'high', ARRAY['CM-3', 'CM-6'], 'overlay:' || o.key,
         jsonb_build_object('key', o.key, 'overlay', true, 'value', o.value, 'bound', o.bound),
         'The Restricted BU overlay value is weaker than its default and no approved exception covers it. Tighten it, or request an exception.'
  FROM ovals o WHERE NOT o.below_floor AND o.weaker AND NOT o.covered
  UNION ALL
  SELECT 'missed_revert', 'high', ARRAY['CA-5', 'CM-6'], 'exception:' || e.id,
         jsonb_build_object('exception_id', e.id, 'key', e.key, 'bu_id', e.bu_id, 'overlay', e.overlay, 'value', e.value, 'expired_at', e.expires_at),
         'An expired exception has not been reverted. Check that the posture service is running; the revert runs automatically.'
  FROM posture.exception e WHERE e.state = 'active' AND e.expires_at < now() - revert_grace
  UNION ALL
  SELECT 'exception_expiry_mismatch', 'critical', ARRAY['CM-5', 'CM-6', 'AU-9'], 'exception:' || l.id,
         jsonb_build_object('exception_id', l.id, 'key', l.key, 'bu_id', l.bu_id, 'overlay', l.overlay,
                            'expires_at', l.expires_at, 'recorded_expires_at', r.expires_at, 'recorded_seq', r.seq),
         'The exception''s expiry differs from the one the audit trail recorded when it was approved or renewed: it was changed '
         || 'outside the posture service. Treat the exception as untrusted; have it re-approved or revoked, and review the database audit log.'
  FROM live l JOIN recorded r ON r.exception_id = l.id::text
  WHERE date_trunc('second', l.expires_at) IS DISTINCT FROM r.expires_at
  UNION ALL
  SELECT 'deployment_exception_expired', 'high',
         ARRAY(SELECT DISTINCT c FROM unnest(ARRAY['CA-5', 'CM-6'] || d.controls) c ORDER BY c),
         'deployment_exception:' || d.id,
         jsonb_build_object('exception_id', d.id, 'check_id', d.check_id, 'subject', d.subject, 'expired_at', d.expires_at,
                            'recheck_requested_at', d.recheck_requested_at, 'recheck', 'failing'),
         'The deployment exception for ' || d.check_id || ' on ' || d.subject || ' expired and the check still fails. Fix the deployment '
         || '(see the check''s remediation) or renew the exception with dual approval; fairctl upgrade refuses until then.'
  FROM posture.deployment_exception d WHERE d.state = 'expired' AND posture.deployment_exception_recheck(d) = 'failing';
$$;

-- The Posture API's 404 for deployment exceptions (0061).
CREATE OR REPLACE FUNCTION posture.exists(kind text, object_id text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  CASE kind
    WHEN 'setting' THEN
      RETURN EXISTS (SELECT 1 FROM posture.setting_def d WHERE d.key = object_id);
    WHEN 'exception' THEN
      RETURN EXISTS (SELECT 1 FROM posture.exception e WHERE e.id::text = object_id);
    WHEN 'deployment_exception' THEN
      RETURN EXISTS (SELECT 1 FROM posture.deployment_exception e WHERE e.id::text = object_id);
    WHEN 'profile' THEN
      RETURN EXISTS (SELECT 1 FROM posture.profile p WHERE p.id = object_id);
    WHEN 'custom_profile' THEN
      RETURN EXISTS (SELECT 1 FROM posture.profile p WHERE p.id = object_id AND p.kind = 'custom');
    WHEN 'switch' THEN
      RETURN EXISTS (SELECT 1 FROM posture.profile_switch s WHERE s.id::text = object_id);
    WHEN 'drift_finding' THEN
      RETURN EXISTS (SELECT 1 FROM posture.drift_finding f WHERE f.id::text = object_id);
    ELSE
      RAISE EXCEPTION 'posture.exists: unknown kind %', kind USING ERRCODE = 'PF004';
  END CASE;
END $$;

REVOKE ALL ON FUNCTION posture.deployment_exception_mac_input(posture.deployment_exception), posture.deployment_exception_set_mac(),
  posture.deployment_exception_recheck(posture.deployment_exception),
  posture.add_deployment_exception(text, text, text, jsonb, text, text, uuid, text), posture.deployment_exceptions_view(),
  posture.expired_deployment_exceptions(), posture.expire_deployment_exceptions(), posture.request_deployment_renewal(uuid, text, text),
  posture.apply_deployment_renewal(uuid), posture.deployment_exception_notices() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION posture.add_deployment_exception(text, text, text, jsonb, text, text, uuid, text) TO app_migrator;
GRANT EXECUTE ON FUNCTION posture.expired_deployment_exceptions() TO app_migrator, app_posture;
GRANT EXECUTE ON FUNCTION posture.deployment_exceptions_view(), posture.expire_deployment_exceptions(),
  posture.request_deployment_renewal(uuid, text, text), posture.apply_deployment_renewal(uuid), posture.deployment_exception_notices()
  TO app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA posture FROM posture_definer;
GRANT USAGE ON SCHEMA posture TO app_migrator;
