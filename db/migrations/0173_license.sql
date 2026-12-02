-- F-014 T-21 (F-014-AC-23, AC-25 to AC-28; design §3.9, §5, ADR-021):
-- licence records and states.
--
--   * install.license: every licence installed, with its document (the
--     signed licence, canonical), digest, signature and key id, who
--     installed it and when. Append-only but superseded_at, set once when
--     another licence replaces it; at most one current licence (PF035).
--     The signature is verified in Go (internal/license, offline, with the
--     release's keys) before anything reaches the database; the database
--     re-checks what it can: the form, the installation identifier, the
--     deployment mode and not_before (PF035, the hint naming the
--     license.Reason).
--   * install.license_event: each transition of a licence recorded once
--     (unique per licence and kind): the notice thresholds expiring_60,
--     expiring_30, expiring_14, expiring_7; ended; grace; limited;
--     limited_ended. Append-only.
--   * install.notice_outbox: the licence notices for F-009 (source
--     install; kinds license.expiring, license.grace, license.limited; to
--     the holders of license.manage at the root, the Platform Admins).
--   * States, computed on read (install.license_state_at): valid; expiring
--     (60 days or fewer left); grace (ended, 30 days); limited; none (no
--     licence). Hours, not calendar days, so that the database and Go
--     (license.StateAt) agree in every time zone.
--   * install.install_license (app_migrator: fairctl install and fairctl
--     license install, actor operator:<name>) and install.put_license
--     (app_posture: PUT /api/v1/posture/license, actor the signed DB
--     context's user, who must hold license.manage at the root, with a
--     reason): the same licence again is accepted and changes nothing;
--     another supersedes the current one (license.installed or
--     license.replaced), and a licence in the limited state ends it
--     (license.limited_ended). Both queue install.license.changed on
--     iam.event_outbox, which the iam worker publishes (FAIR_IAM stream):
--     services forget the licence state they cached.
--   * install.license_sweep (app_posture, the posture service's notices
--     loop): records the current licence's transitions once each with
--     their events (license.expired, license.grace_started,
--     license.limited_started) and queues one notice per sweep, for the
--     latest milestone crossed (a threshold crossed together with a later
--     one is recorded without a notice).
--   * install.license_state() for app_rw and app_integrate (the limited
--     state's gate, T-22), app_posture and app_migrator;
--     install.license_status() and install.license_binding() for
--     app_posture and app_migrator (never the signature).
--   * F-009: the notice source install (notify.kind, notify.collect,
--     notify.recheck: item license, holders of license.manage only).

CREATE TABLE install.license (
  id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id      text        NOT NULL CHECK (license_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
  installation_id uuid        NOT NULL,
  customer_id     text        NOT NULL CHECK (customer_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
  modes           text[]      NOT NULL CHECK (cardinality(modes) BETWEEN 1 AND 3 AND modes <@ ARRAY['saas', 'self-hosted', 'air-gapped']),
  not_before      timestamptz NOT NULL,
  not_after       timestamptz NOT NULL,
  updates_until   date        NOT NULL,
  document        jsonb       NOT NULL CHECK (jsonb_typeof(document) = 'object' AND octet_length(document::text) <= 65536),
  digest          text        NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  signature       text        NOT NULL CHECK (char_length(signature) BETWEEN 1 AND 1024),
  key_id          text        NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
  installed_at    timestamptz NOT NULL DEFAULT now(),
  installed_by    text        NOT NULL CHECK (char_length(installed_by) BETWEEN 1 AND 220),
  superseded_at   timestamptz,
  CHECK (not_after > not_before)
);
CREATE UNIQUE INDEX license_current ON install.license ((true)) WHERE superseded_at IS NULL;

CREATE TABLE install.license_event (
  license uuid        NOT NULL REFERENCES install.license (id),
  kind    text        NOT NULL CHECK (kind IN ('expiring_60', 'expiring_30', 'expiring_14', 'expiring_7', 'ended', 'grace', 'limited',
                                               'limited_ended')),
  at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (license, kind)
);

CREATE TABLE install.notice_outbox (
  id           bigserial   PRIMARY KEY,
  kind         text        NOT NULL CHECK (kind IN ('license.expiring', 'license.grace', 'license.limited')),
  license      uuid        NOT NULL REFERENCES install.license (id),
  days_before  integer     CHECK (days_before IN (60, 30, 14, 7)),
  created_at   timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  CHECK ((kind = 'license.expiring') = (days_before IS NOT NULL))
);

REVOKE ALL ON install.license, install.license_event, install.notice_outbox FROM PUBLIC;
GRANT SELECT, INSERT ON install.license, install.license_event, install.notice_outbox TO install_definer;
GRANT UPDATE (superseded_at) ON install.license TO install_definer;
GRANT USAGE ON SEQUENCE install.notice_outbox_id_seq TO install_definer;
GRANT USAGE ON SCHEMA install TO notify_definer;
GRANT SELECT, UPDATE (delivered_at) ON install.notice_outbox TO notify_definer;

-- Rules (PF035), for every role: a licence changes only by being
-- superseded, once; events never change; nothing is deleted or truncated.
CREATE FUNCTION install.license_before_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF OLD.superseded_at IS NOT NULL OR NEW.superseded_at IS NULL
     OR (to_jsonb(NEW) - 'superseded_at') IS DISTINCT FROM (to_jsonb(OLD) - 'superseded_at') THEN
    RAISE EXCEPTION 'install: a licence record changes only by being superseded, once' USING ERRCODE = 'PF035', HINT = 'immutable';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER supersede BEFORE UPDATE ON install.license FOR EACH ROW EXECUTE FUNCTION install.license_before_update();
CREATE TRIGGER no_delete BEFORE DELETE ON install.license FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON install.license_event FOR EACH ROW EXECUTE FUNCTION install.no_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.license FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.license_event FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON install.notice_outbox FOR EACH STATEMENT EXECUTE FUNCTION install.refuse_truncate();

-- What put_license needs: the caller from the signed DB context, the
-- permission at the root.
GRANT USAGE ON SCHEMA authz TO install_definer;
GRANT EXECUTE ON FUNCTION iam.holds_permission(uuid, text, uuid), iam.root_bu() TO install_definer;
SET ROLE authz_definer;
GRANT EXECUTE ON FUNCTION authz.ctx_scope() TO install_definer;
RESET ROLE;
SET LOCAL ROLE fair_owner;

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

-- The state of a licence ending at not_after, at an instant (license.StateAt).
CREATE FUNCTION install.license_state_at(not_after timestamptz, at timestamptz) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE
    WHEN at < not_after - interval '1440 hours' THEN 'valid'
    WHEN at <= not_after THEN 'expiring'
    WHEN at <= not_after + interval '720 hours' THEN 'grace'
    ELSE 'limited'
  END
$$;

-- The installation's licence state now: none without a licence.
CREATE FUNCTION install.license_state() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce((SELECT install.license_state_at(l.not_after, now()) FROM install.license l WHERE l.superseded_at IS NULL), 'none');
$$;

-- What a licence is verified against (license.Expect): the recorded
-- installation and mode (no row before an installation is recorded).
CREATE FUNCTION install.license_binding(OUT installation_id text, OUT mode text) RETURNS SETOF record
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.installation_id::text, i.mode FROM install.installation i;
$$;

-- A licence event, in the caller's transaction.
CREATE FUNCTION install.license_emit(type text, actor text, l install.license, reason text, attrs jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('audit', jsonb_build_object('type', type, 'severity', 'high', 'actor', actor, 'target', 'license:' || l.license_id,
    'attributes', jsonb_build_object('license_id', l.license_id, 'not_after', to_char(l.not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
      || coalesce(attrs, '{}'))
    || CASE WHEN nullif(btrim(reason), '') IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('reason', btrim(reason)) END);
$$;

-- Services forget the licence state they cached (install.license.changed).
CREATE FUNCTION install.license_changed(state text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO iam.event_outbox (topic, payload) VALUES ('install.license.changed', jsonb_build_object('state', state));
$$;

-- A licence verified in Go, stored and applied at once (design §3.9). The
-- database re-checks what it can and refuses with PF035, the hint naming
-- the reason (license.Reason: invalid, other_installation,
-- mode_not_permitted, not_yet_valid; not_installed before an installation
-- is recorded). The same licence again returns 'unchanged'.
CREATE FUNCTION install.store_license(doc jsonb, digest text, signature text, key_id text, actor text, reason text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i     install.installation;
  cur   install.license;
  n     install.license;
  ms    text[];
  nb    timestamptz;
  na    timestamptz;
  uu    date;
  ended boolean := false;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('install.license'));
  SELECT * INTO i FROM install.installation;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no installation is recorded; the first licence comes with fairctl install' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  IF jsonb_typeof(doc) IS DISTINCT FROM 'object' OR doc ->> 'format' IS DISTINCT FROM 'fair.license-file.v1'
     OR coalesce(doc ->> 'license_id', '') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
     OR coalesce(doc #>> '{customer,id}', '') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
     OR coalesce(doc ->> 'installation_id', '') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR jsonb_typeof(doc -> 'modes') IS DISTINCT FROM 'array'
     OR coalesce(digest, '') !~ '^[0-9a-f]{64}$' OR coalesce(key_id, '') !~ '^[0-9a-f]{64}$' OR btrim(coalesce(signature, '')) = '' THEN
    RAISE EXCEPTION 'install: not a well-formed licence' USING ERRCODE = 'PF035', HINT = 'invalid';
  END IF;
  ms := ARRAY(SELECT jsonb_array_elements_text(doc -> 'modes'));
  BEGIN
    nb := (doc ->> 'not_before')::timestamptz;
    na := (doc ->> 'not_after')::timestamptz;
    uu := (doc ->> 'updates_until')::date;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'install: the licence''s dates do not parse' USING ERRCODE = 'PF035', HINT = 'invalid';
  END;
  IF nb IS NULL OR na IS NULL OR uu IS NULL OR na <= nb OR cardinality(ms) = 0 OR NOT ms <@ ARRAY['saas', 'self-hosted', 'air-gapped'] THEN
    RAISE EXCEPTION 'install: not a well-formed licence' USING ERRCODE = 'PF035', HINT = 'invalid';
  END IF;
  IF (doc ->> 'installation_id')::uuid <> i.installation_id THEN
    RAISE EXCEPTION 'install: licence % is for installation %, not this installation (%)', doc ->> 'license_id', doc ->> 'installation_id',
      i.installation_id USING ERRCODE = 'PF035', HINT = 'other_installation';
  END IF;
  IF NOT i.mode = ANY (ms) THEN
    RAISE EXCEPTION 'install: licence % does not permit %', doc ->> 'license_id', i.mode USING ERRCODE = 'PF035', HINT = 'mode_not_permitted';
  END IF;
  IF nb > now() THEN
    RAISE EXCEPTION 'install: licence % is valid from %', doc ->> 'license_id', nb USING ERRCODE = 'PF035', HINT = 'not_yet_valid';
  END IF;
  SELECT * INTO cur FROM install.license x WHERE x.superseded_at IS NULL;
  IF FOUND AND cur.digest = store_license.digest THEN
    RETURN jsonb_build_object('outcome', 'unchanged', 'license_id', cur.license_id, 'state', install.license_state());
  END IF;
  IF cur.id IS NOT NULL THEN
    ended := EXISTS (SELECT 1 FROM install.license_event e WHERE e.license = cur.id AND e.kind = 'limited')
             AND NOT EXISTS (SELECT 1 FROM install.license_event e WHERE e.license = cur.id AND e.kind = 'limited_ended');
    UPDATE install.license x SET superseded_at = now() WHERE x.id = cur.id;
  END IF;
  INSERT INTO install.license (license_id, installation_id, customer_id, modes, not_before, not_after, updates_until, document, digest,
    signature, key_id, installed_by)
  VALUES (doc ->> 'license_id', (doc ->> 'installation_id')::uuid, doc #>> '{customer,id}', ms, nb, na, uu, doc, store_license.digest,
    btrim(store_license.signature), store_license.key_id, actor)
  RETURNING * INTO n;
  IF cur.id IS NULL THEN
    PERFORM install.license_emit('license.installed', actor, n, reason, jsonb_build_object('key_id', n.key_id, 'digest', n.digest,
      'not_before', doc ->> 'not_before', 'updates_until', doc ->> 'updates_until', 'state', install.license_state_at(n.not_after, now())));
  ELSE
    PERFORM install.license_emit('license.replaced', actor, n, reason, jsonb_build_object('key_id', n.key_id, 'digest', n.digest,
      'not_before', doc ->> 'not_before', 'updates_until', doc ->> 'updates_until', 'state', install.license_state_at(n.not_after, now()),
      'previous_license_id', cur.license_id));
  END IF;
  IF ended THEN
    INSERT INTO install.license_event (license, kind) VALUES (cur.id, 'limited_ended');
    PERFORM install.license_emit('license.limited_ended', actor, cur, reason, jsonb_build_object('new_license_id', n.license_id));
  END IF;
  PERFORM install.license_changed(install.license_state());
  RETURN jsonb_build_object('outcome', CASE WHEN cur.id IS NULL THEN 'installed' ELSE 'replaced' END, 'license_id', n.license_id,
    'previous_license_id', cur.license_id, 'limited_ended', ended, 'state', install.license_state());
END $$;

-- fairctl (app_migrator): install and `fairctl license install`.
CREATE FUNCTION install.install_license(doc jsonb, digest text, signature text, key_id text, operator text, reason text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF btrim(coalesce(operator, '')) = '' OR char_length(btrim(operator)) > 200 THEN
    RAISE EXCEPTION 'install: a licence install names its operator' USING ERRCODE = 'PF035', HINT = 'operator';
  END IF;
  IF reason IS NOT NULL AND audit.looks_secret(reason) THEN
    RAISE EXCEPTION 'install: the reason looks like a secret' USING ERRCODE = 'PF035', HINT = 'secret';
  END IF;
  RETURN install.store_license(doc, digest, signature, key_id, 'operator:' || btrim(operator), reason);
END $$;

-- The Posture API (app_posture): as the signed DB context's user, who must
-- hold license.manage at the root, with a reason.
CREATE FUNCTION install.put_license(doc jsonb, digest text, signature text, key_id text, reason text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u uuid := (authz.ctx_scope()).user_id;
BEGIN
  IF u IS NULL THEN
    RAISE EXCEPTION 'install: installing a licence needs a valid signed database context' USING ERRCODE = 'PF035', HINT = 'no_context';
  END IF;
  IF NOT iam.holds_permission(u, 'license.manage', iam.root_bu()) THEN
    RAISE EXCEPTION 'install: license.manage is required' USING ERRCODE = 'PF035', HINT = 'forbidden';
  END IF;
  IF btrim(coalesce(reason, '')) = '' OR char_length(reason) > 1000 THEN
    RAISE EXCEPTION 'install: installing a licence takes a reason (at most 1,000 characters)' USING ERRCODE = 'PF035', HINT = 'reason';
  END IF;
  IF audit.looks_secret(reason) THEN
    RAISE EXCEPTION 'install: the reason looks like a secret' USING ERRCODE = 'PF035', HINT = 'secret';
  END IF;
  RETURN install.store_license(doc, digest, signature, key_id, u::text, reason);
END $$;

-- The posture service's notices loop: the current licence's transitions,
-- each recorded once with its event, and one notice for the latest
-- milestone crossed (AC-25, AC-26, AC-28).
CREATE FUNCTION install.license_sweep() RETURNS TABLE (license_id text, kind text, notice text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  l       install.license;
  t       integer;
  days    integer;
  newest  text;
  changed boolean := false;
  done    text[];
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('install.license'));
  SELECT * INTO l FROM install.license x WHERE x.superseded_at IS NULL;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  done := ARRAY(SELECT e.kind FROM install.license_event e WHERE e.license = l.id);
  FOREACH t IN ARRAY ARRAY[60, 30, 14, 7] LOOP
    IF now() >= l.not_after - make_interval(hours => 24 * t) AND NOT ('expiring_' || t) = ANY (done) THEN
      INSERT INTO install.license_event (license, kind) VALUES (l.id, 'expiring_' || t);
      days := t;
      newest := 'license.expiring';
      license_id := l.license_id; kind := 'expiring_' || t; notice := NULL;
      RETURN NEXT;
    END IF;
  END LOOP;
  IF now() > l.not_after AND NOT 'ended' = ANY (done) THEN
    INSERT INTO install.license_event (license, kind) VALUES (l.id, 'ended');
    PERFORM install.license_emit('license.expired', 'system:posture', l, NULL, '{}');
    changed := true;
    license_id := l.license_id; kind := 'ended'; notice := NULL;
    RETURN NEXT;
  END IF;
  IF now() > l.not_after AND NOT 'grace' = ANY (done) THEN
    INSERT INTO install.license_event (license, kind) VALUES (l.id, 'grace');
    PERFORM install.license_emit('license.grace_started', 'system:posture', l, NULL, jsonb_build_object('grace_ends',
      to_char((l.not_after + interval '720 hours') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')));
    newest := 'license.grace';
    changed := true;
    license_id := l.license_id; kind := 'grace'; notice := NULL;
    RETURN NEXT;
  END IF;
  IF now() > l.not_after + interval '720 hours' AND NOT 'limited' = ANY (done) THEN
    INSERT INTO install.license_event (license, kind) VALUES (l.id, 'limited');
    PERFORM install.license_emit('license.limited_started', 'system:posture', l, NULL, '{}');
    newest := 'license.limited';
    changed := true;
    license_id := l.license_id; kind := 'limited'; notice := NULL;
    RETURN NEXT;
  END IF;
  IF newest IS NOT NULL THEN
    INSERT INTO install.notice_outbox (kind, license, days_before)
    VALUES (newest, l.id, CASE WHEN newest = 'license.expiring' THEN days END);
    license_id := l.license_id; kind := NULL; notice := newest || CASE WHEN newest = 'license.expiring' THEN ':' || days ELSE '' END;
    RETURN NEXT;
  END IF;
  IF changed THEN
    PERFORM install.license_changed(install.license_state());
  END IF;
END $$;

-- The licence as the Posture page and fairctl show it: state, dates,
-- identifiers, transitions; never the signature.
CREATE FUNCTION install.license_status() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object(
    'state', install.license_state(),
    'installation_id', (SELECT i.installation_id FROM install.installation i),
    'mode', (SELECT i.mode FROM install.installation i),
    'license', (SELECT jsonb_build_object('license_id', l.license_id, 'customer', l.document -> 'customer', 'installation_id', l.installation_id,
                  'modes', to_jsonb(l.modes), 'issued_at', l.document ->> 'issued_at', 'not_before', l.not_before, 'not_after', l.not_after,
                  'updates_until', l.updates_until, 'named_users', l.document -> 'named_users', 'grace_ends', l.not_after + interval '720 hours',
                  'days_left', floor(extract(epoch FROM (l.not_after - now())) / 86400)::integer, 'key_id', l.key_id, 'digest', l.digest,
                  'installed_at', l.installed_at, 'installed_by', l.installed_by,
                  'events', coalesce((SELECT jsonb_agg(jsonb_build_object('kind', e.kind, 'at', e.at) ORDER BY e.at, e.kind)
                                      FROM install.license_event e WHERE e.license = l.id), '[]'))
                FROM install.license l WHERE l.superseded_at IS NULL),
    'history', coalesce((SELECT jsonb_agg(jsonb_build_object('license_id', h.license_id, 'not_before', h.not_before, 'not_after', h.not_after,
                  'digest', h.digest, 'installed_at', h.installed_at, 'installed_by', h.installed_by, 'superseded_at', h.superseded_at)
                  ORDER BY h.installed_at DESC)
                FROM (SELECT * FROM install.license x ORDER BY x.installed_at DESC LIMIT 20) h), '[]'));
$$;

-- A licence notice's title for F-009.
CREATE FUNCTION install.notice_item(license uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce((SELECT jsonb_build_object('title', 'Licence ' || l.license_id || ' ends '
                     || to_char(l.not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI "UTC"'))
                   FROM install.license l WHERE l.id = notice_item.license), '{}');
$$;

REVOKE ALL ON FUNCTION install.license_state_at(timestamptz, timestamptz), install.license_state(), install.license_binding(),
  install.license_emit(text, text, install.license, text, jsonb), install.license_changed(text),
  install.store_license(jsonb, text, text, text, text, text), install.install_license(jsonb, text, text, text, text, text),
  install.put_license(jsonb, text, text, text, text), install.license_sweep(), install.license_status(), install.notice_item(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.license_state() TO app_rw, app_integrate, app_posture, app_migrator;
GRANT EXECUTE ON FUNCTION install.license_status(), install.license_binding() TO app_posture, app_migrator;
GRANT EXECUTE ON FUNCTION install.install_license(jsonb, text, text, text, text, text) TO app_migrator;
GRANT EXECUTE ON FUNCTION install.put_license(jsonb, text, text, text, text), install.license_sweep() TO app_posture;
GRANT EXECUTE ON FUNCTION install.notice_item(uuid) TO notify_definer;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;

-- F-009: the source install.
DO $$
DECLARE c text;
BEGIN
  SELECT conname INTO c FROM pg_constraint WHERE conrelid = 'notify.kind'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%source%';
  EXECUTE format('ALTER TABLE notify.kind DROP CONSTRAINT %I', c);
END $$;
ALTER TABLE notify.kind ADD CONSTRAINT kind_source_check
  CHECK (source IN ('estimate', 'acceptance', 'posture', 'iam', 'finding', 'register', 'report', 'integration', 'install', 'notify'));

GRANT CREATE ON SCHEMA notify TO notify_definer;
SET ROLE notify_definer;

CREATE OR REPLACE FUNCTION notify.collect(titles boolean, batch integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r         record;
  it        jsonb;
  collected integer := 0;
  unknown   integer := 0;
  n         uuid;
BEGIN
  IF batch IS NULL OR batch < 1 OR batch > 10000 THEN
    RAISE EXCEPTION 'notify.collect: batch is 1 to 10,000' USING ERRCODE = 'PF028', HINT = 'invalid_batch';
  END IF;
  -- F-004: estimate requests, to their estimator.
  FOR r IN SELECT * FROM estimate.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := estimate.notice_item(r.request_id);
    n := notify.add_notice('estimate', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid, 'estimate_request', r.request_id::text,
      '/estimates/' || r.request_id, it ->> 'title', jsonb_build_object('users', jsonb_build_array(r.user_id)), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE estimate.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-008: acceptances, to the users the row names or (decision_needed)
  -- the approvers who may decide it, resolved at fan-out.
  FOR r IN SELECT * FROM acceptance.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := acceptance.notice_item(r.acceptance_id);
    n := notify.add_notice('acceptance', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid, 'acceptance', r.acceptance_id::text,
      '/acceptances/' || r.acceptance_id, it ->> 'title',
      CASE WHEN r.user_id IS NULL THEN jsonb_build_object('deciders', r.acceptance_id) ELSE jsonb_build_object('users', jsonb_build_array(r.user_id)) END,
      titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE acceptance.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-015: setting exceptions, to the users and permission holders named.
  FOR r IN SELECT * FROM posture.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    n := notify.add_notice('posture', r.kind, r.id::text, r.created_at, (r.payload ->> 'bu_id')::uuid, 'posture', r.payload ->> 'exception_id',
      '/posture', r.payload ->> 'key', r.recipients, titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE posture.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-001: break-glass, to the holders of breakglass.manage.
  FOR r IN SELECT * FROM iam.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    n := notify.add_notice('iam', r.kind, r.id::text, r.created_at, NULL, 'breakglass', r.payload ->> 'user_id',
      '/audit?target=' || coalesce('user:' || (r.payload ->> 'user_id'), 'breakglass'), NULL,
      jsonb_build_object('permission_holders', 'breakglass.manage'), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE iam.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- Security findings, to the holders of drift.acknowledge.
  FOR r IN SELECT * FROM posture.finding_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    n := notify.add_notice('finding', 'finding.opened', r.id::text, r.created_at, NULL, 'finding', r.finding_id::text, '/posture',
      r.check_id, jsonb_build_object('permission_holders', 'drift.acknowledge', 'severity', r.severity), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE posture.finding_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-007: the register's stale and overdue notices, to the risk's owner.
  FOR r IN SELECT * FROM register.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := register.notice_risk(r.risk_id);
    n := notify.add_notice('register', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid, 'risk', r.risk_id::text,
      '/register/risks/' || r.risk_id, it ->> 'title', jsonb_build_object('users', jsonb_build_array(r.user_id)), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE register.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-010: reports, to their requester (ready, failed) or a schedule's
  -- owner (suspended).
  FOR r IN SELECT * FROM report.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := report.notice_item(r.run_id, r.schedule_id);
    n := notify.add_notice('report', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid,
      CASE WHEN r.run_id IS NULL THEN 'report_schedule' ELSE 'report' END, coalesce(r.run_id, r.schedule_id)::text,
      CASE WHEN r.run_id IS NULL THEN '/reports/schedules/' || r.schedule_id ELSE '/reports/' || r.run_id END, it ->> 'title',
      jsonb_build_object('users', jsonb_build_array(r.user_id)), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE report.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-011: an integration's proposals waiting for review, to the holders
  -- of their kind's edit permission at its BU.
  FOR r IN SELECT * FROM integration.notice_outbox o WHERE o.delivered_at IS NULL AND o.kind = 'integration.proposals_waiting'
           ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := integration.notice_item(r.integration_id);
    n := notify.add_notice('integration', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid, 'integration_run', r.run_id::text,
      '/integrations/proposals?run=' || r.run_id, it ->> 'title', jsonb_build_object('permission_holders', r.permission), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE integration.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-011: a control a scenario relies on is no longer in place, to the
  -- scenario's owner.
  FOR r IN SELECT * FROM integration.notice_outbox o WHERE o.delivered_at IS NULL AND o.kind = 'control.lapsed'
           ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := integration.lapsed_item(r.scenario_id);
    n := notify.add_notice('integration', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid, 'scenario', r.scenario_id::text,
      '/scenarios/' || r.scenario_id, it ->> 'title', jsonb_build_object('users', jsonb_build_array(r.user_id)), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE integration.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-011 T-17: a connector failed three runs in a row, to the holders of
  -- integration.manage at its BU.
  FOR r IN SELECT * FROM integration.notice_outbox o WHERE o.delivered_at IS NULL AND o.kind = 'integration.run_failed'
           ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := integration.notice_item(r.integration_id);
    n := notify.add_notice('integration', r.kind, r.id::text, r.created_at, (it ->> 'bu_id')::uuid, 'integration', r.integration_id::text,
      '/integrations/' || r.integration_id, it ->> 'title', jsonb_build_object('permission_holders', 'integration.manage'), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE integration.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  -- F-014: licence notices, to the holders of license.manage at the root
  -- (the Platform Admins).
  FOR r IN SELECT * FROM install.notice_outbox o WHERE o.delivered_at IS NULL ORDER BY o.id LIMIT batch FOR UPDATE SKIP LOCKED LOOP
    it := install.notice_item(r.license);
    n := notify.add_notice('install', r.kind, r.id::text, r.created_at, NULL, 'license', r.license::text, '/posture', it ->> 'title',
      jsonb_build_object('permission_holders', 'license.manage'), titles);
    IF n IS NULL THEN unknown := unknown + 1; CONTINUE; END IF;
    UPDATE install.notice_outbox o SET delivered_at = now() WHERE o.id = r.id;
    collected := collected + 1;
  END LOOP;
  RETURN jsonb_build_object('collected', collected, 'unknown', unknown);
END $$;

-- As 0153, and a licence notice only to a holder of license.manage.
CREATE OR REPLACE FUNCTION notify.recheck(n notify.notice, u uuid, via text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE
    WHEN NOT EXISTS (SELECT 1 FROM iam.app_user x WHERE x.id = u AND x.status = 'active') THEN 'inactive'
    WHEN via IS NOT NULL AND NOT EXISTS (SELECT 1 FROM iam.permission_holders(via, n.bu_id, 100000) h WHERE h.id = u) THEN 'no_permission'
    WHEN n.item_type = 'acceptance' AND NOT coalesce((SELECT (s.read_bus -> 'acceptance') ? n.bu_id::text FROM authz.user_scope s WHERE s.user_id = u), false)
      THEN 'not_visible'
    WHEN n.item_type = 'estimate_request' AND NOT estimate.notice_addressed(n.item_id::uuid, u) THEN 'not_visible'
    WHEN n.item_type = 'risk' AND NOT coalesce((SELECT (s.read_bus -> 'register') ? n.bu_id::text FROM authz.user_scope s WHERE s.user_id = u), false)
      THEN 'not_visible'
    WHEN n.item_type = 'scenario' AND NOT coalesce((SELECT (s.read_bus -> 'scenario') ? n.bu_id::text FROM authz.user_scope s WHERE s.user_id = u), false)
      THEN 'not_visible'
    WHEN n.item_type = 'report' AND NOT EXISTS (SELECT 1 FROM report.run x WHERE x.id = n.item_id::uuid AND x.requested_by = u) THEN 'not_visible'
    WHEN n.item_type = 'report_schedule' AND NOT EXISTS (SELECT 1 FROM report.schedule x WHERE x.id = n.item_id::uuid AND x.owner = u) THEN 'not_visible'
    WHEN n.item_type = 'license' AND NOT EXISTS (SELECT 1 FROM iam.permission_holders('license.manage', n.bu_id, 100000) h WHERE h.id = u)
      THEN 'no_permission'
  END
$$;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA notify FROM notify_definer;
