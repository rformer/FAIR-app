-- F-014 T-18a (F-014-AC-09, AC-12, AC-13; design §3.4 steps 8 to 10,
-- §3.6, D-OQ8, D-OQ13; F-001 addition, design §10 item 8): install records
-- and identity.
--
--   * iam.bootstrap_idp / iam.bootstrap_admin (fair_owner: fairctl install
--     and `iam bootstrap idp|admin`, connected as app_migrator): the first
--     identity provider and Platform Admin, only while nobody has signed in
--     (iam.nobody_signed_in: no session ever recorded, no user with a
--     sign-in). The admin is created bound to the IdP's subject and made
--     Platform Admin through iam.bootstrap_platform_admin; an email that
--     belongs to another account is refused, never linked. The same call
--     again is accepted (fairctl install -resume), anything else refused.
--     The admin's source is 'jit' (provisioned outside SCIM). Audited:
--     idp.bootstrapped, user.admin_bootstrapped (actor operator:<name>).
--   * posture.seed, posture.decide_k8s_access, posture.k8s_access_status,
--     posture.register_settings and the new posture.seeded_profile for
--     fair_owner, so that fairctl records the seed and the scanner consent
--     as app_migrator (design §5), and registers F-001's settings before it
--     enables break-glass (breakglass.enabled must be registered; the iam
--     service registers the same definitions when it starts, which never
--     weakens anything).
--   * install.begin_install: the installation and its install release
--     record, once (a resume gets the same release record back).
--   * install.complete: step 10, in one transaction: the install report,
--     the release finished, the installation open, install.completed. The
--     same report again is accepted; another refused (PF035).
--   * install.record_decision also records install.attested for an
--     attestation ("attested, not verified").
--   * install.set_state queues iam.install.state_changed on every change,
--     which the iam worker publishes to NATS (FAIR_IAM stream): services
--     forget the installation state they cached (D-OQ13; the 10-second
--     cache stays the fallback).

-- The identity bootstrap -------------------------------------------------

-- Nobody has signed in: no session was ever recorded and no user has a
-- sign-in (service accounts' tokens count too).
CREATE FUNCTION iam.nobody_signed_in() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NOT EXISTS (SELECT 1 FROM iam.session) AND NOT EXISTS (SELECT 1 FROM iam.app_user u WHERE u.last_login_at IS NOT NULL);
$$;

-- The first identity provider (metadata parsed and checked in Go,
-- internal/authn.BootstrapIDP), enabled at once. fingerprints are its
-- trust anchors' fingerprints, for the audit trail.
CREATE FUNCTION iam.bootstrap_idp(idp_kind text, idp_name text, domains text[], md jsonb, fingerprints text[], operator text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i    iam.idp;
  doms text[];
BEGIN
  IF btrim(coalesce(operator, '')) = '' OR char_length(btrim(operator)) > 200 THEN
    RAISE EXCEPTION 'the bootstrap names its operator' USING ERRCODE = 'PF004', HINT = 'operator';
  END IF;
  IF idp_kind IS NULL OR idp_kind NOT IN ('saml', 'oidc', 'keycloak') THEN
    RAISE EXCEPTION 'the IdP kind is saml, oidc or keycloak' USING ERRCODE = 'PF004', HINT = 'kind';
  END IF;
  IF btrim(coalesce(idp_name, '')) = '' THEN
    RAISE EXCEPTION 'the IdP has a name' USING ERRCODE = 'PF004', HINT = 'name';
  END IF;
  IF md IS NULL OR jsonb_typeof(md) <> 'object' OR md = '{}'::jsonb THEN
    RAISE EXCEPTION 'the IdP needs its metadata' USING ERRCODE = 'PF004', HINT = 'metadata';
  END IF;
  doms := ARRAY(SELECT DISTINCT lower(btrim(d)) FROM unnest(coalesce(domains, '{}')) d WHERE btrim(d) <> '' ORDER BY 1);
  IF cardinality(doms) = 0 THEN
    RAISE EXCEPTION 'the first IdP serves at least one email domain' USING ERRCODE = 'PF004', HINT = 'domains';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('iam.bootstrap'));
  SELECT * INTO i FROM iam.idp x WHERE x.name = btrim(idp_name);
  IF FOUND THEN
    IF i.kind = idp_kind AND i.email_domains = doms AND i.metadata = md AND i.enabled THEN
      RETURN i.id; -- the same again (fairctl install -resume)
    END IF;
    RAISE EXCEPTION 'an IdP named % is configured otherwise', i.name USING ERRCODE = 'PF003', HINT = 'idp_differs';
  END IF;
  IF EXISTS (SELECT 1 FROM iam.idp) THEN
    RAISE EXCEPTION 'an identity provider is configured already; add others in the application' USING ERRCODE = 'PF003', HINT = 'idp_exists';
  END IF;
  IF NOT iam.nobody_signed_in() THEN
    RAISE EXCEPTION 'the installation is in use; configure identity providers in the application' USING ERRCODE = 'PF003', HINT = 'in_use';
  END IF;
  INSERT INTO iam.idp (kind, name, email_domains, metadata, metadata_source, enabled)
  VALUES (idp_kind, btrim(idp_name), doms, md, 'file', true) RETURNING * INTO i;
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('audit', jsonb_build_object('type', 'idp.bootstrapped', 'severity', 'high', 'actor', 'operator:' || btrim(operator),
    'target', 'idp:' || i.id, 'attributes', jsonb_build_object('name', i.name, 'kind', i.kind, 'email_domains', i.email_domains,
      'metadata_source', i.metadata_source, 'fingerprints', coalesce(fingerprints, '{}'))));
  RETURN i.id;
END $$;

-- The first Platform Admin: the user the IdP's subject identifies, created
-- bound to it, made Platform Admin at the root. Returns the user.
CREATE FUNCTION iam.bootstrap_admin(idp_name text, subject text, user_email text, display text, operator text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i      iam.idp;
  u      iam.app_user;
  em     text := lower(btrim(coalesce(user_email, '')));
  domain text;
BEGIN
  IF btrim(coalesce(operator, '')) = '' OR char_length(btrim(operator)) > 200 THEN
    RAISE EXCEPTION 'the bootstrap names its operator' USING ERRCODE = 'PF004', HINT = 'operator';
  END IF;
  IF btrim(coalesce(subject, '')) = '' OR char_length(subject) > 1024 THEN
    RAISE EXCEPTION 'the admin''s IdP subject is required' USING ERRCODE = 'PF004', HINT = 'subject';
  END IF;
  IF em !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' THEN
    RAISE EXCEPTION 'the admin''s email address is required' USING ERRCODE = 'PF004', HINT = 'email';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('iam.assignment'));
  SELECT * INTO i FROM iam.idp x WHERE x.name = btrim(idp_name) AND x.enabled;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'no enabled IdP named %', idp_name USING ERRCODE = 'PF003', HINT = 'no_idp';
  END IF;
  domain := split_part(em, '@', 2);
  IF cardinality(i.email_domains) > 0 AND NOT domain = ANY (i.email_domains) THEN
    RAISE EXCEPTION 'the email domain % is not served by IdP %', domain, i.name USING ERRCODE = 'PF004', HINT = 'domain';
  END IF;
  SELECT * INTO u FROM iam.app_user x WHERE x.idp_id = i.id AND x.external_id = subject;
  IF FOUND THEN
    IF lower(u.email) <> em THEN
      RAISE EXCEPTION 'the subject belongs to another account' USING ERRCODE = 'PF003', HINT = 'admin_differs';
    END IF;
    IF u.status = 'active' AND iam.is_root_grantor(u.id) THEN
      RETURN u.id; -- the same again (fairctl install -resume)
    END IF;
  ELSIF EXISTS (SELECT 1 FROM iam.app_user x WHERE lower(x.email) = em) THEN
    RAISE EXCEPTION 'the email belongs to another account; accounts are never linked by email' USING ERRCODE = 'PF003', HINT = 'email_taken';
  END IF;
  IF NOT iam.nobody_signed_in() THEN
    RAISE EXCEPTION 'the installation is in use; assign Platform Admins in the application' USING ERRCODE = 'PF003', HINT = 'in_use';
  END IF;
  IF EXISTS (SELECT 1 FROM iam.app_user x WHERE iam.is_root_grantor(x.id)) THEN
    RAISE EXCEPTION 'a Platform Admin exists already' USING ERRCODE = 'PF003', HINT = 'admin_exists';
  END IF;
  IF u.id IS NULL THEN
    INSERT INTO iam.app_user (idp_id, external_id, email, display_name, status, source)
    VALUES (i.id, subject, em, coalesce(nullif(btrim(display), ''), em), 'active', 'jit')
    RETURNING * INTO u;
  END IF;
  PERFORM iam.bootstrap_platform_admin(u.id);
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('audit', jsonb_build_object('type', 'user.admin_bootstrapped', 'severity', 'high', 'actor', 'operator:' || btrim(operator),
    'target', 'user:' || u.id, 'attributes', jsonb_build_object('email', u.email, 'external_id', subject, 'idp', i.id)));
  RETURN u.id;
END $$;

REVOKE ALL ON FUNCTION iam.nobody_signed_in(), iam.bootstrap_idp(text, text, text[], jsonb, text[], text),
  iam.bootstrap_admin(text, text, text, text, text) FROM PUBLIC;

-- Posture, recorded by fairctl as fair_owner --------------------------------

GRANT CREATE ON SCHEMA posture TO posture_definer;
SET ROLE posture_definer;

-- The seeded profile (no row before the seed).
CREATE FUNCTION posture.seeded_profile(OUT profile_id text, OUT version text) RETURNS SETOF record
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT a.profile_id, a.version FROM posture.active_profile a;
$$;
REVOKE ALL ON FUNCTION posture.seeded_profile() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION posture.seeded_profile(), posture.seed(text, text), posture.decide_k8s_access(text, text, text, text),
  posture.k8s_access_status(), posture.register_settings(text, text, jsonb) TO fair_owner;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA posture FROM posture_definer;

-- The install records ------------------------------------------------------

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

-- The installation and its install release record (step 8): recorded once;
-- the same again returns the same release record.
CREATE FUNCTION install.begin_install(installation_id uuid, customer_id text, mode text, release text, manifest_digest text,
  package_digest text, operator text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  st  text;
  rid uuid;
BEGIN
  st := install.record_installation(begin_install.installation_id, begin_install.customer_id, begin_install.mode, begin_install.operator);
  SELECT r.id INTO rid FROM install.release r
  WHERE r.kind = 'install' AND r.release = begin_install.release AND r.manifest_digest = begin_install.manifest_digest
    AND (r.outcome IS NULL OR r.outcome = 'succeeded')
  ORDER BY r.started_at DESC LIMIT 1;
  IF FOUND THEN
    RETURN rid;
  END IF;
  IF st <> 'installing' THEN
    RAISE EXCEPTION 'install: the installation is %; it is not installed again', st USING ERRCODE = 'PF035', HINT = 'installed';
  END IF;
  RETURN install.start_release(begin_install.release, 'install', begin_install.manifest_digest, begin_install.package_digest, NULL,
    begin_install.operator);
END $$;

-- Step 10 in one transaction: the report, the release finished, the
-- installation open, install.completed. Returns false when this report was
-- recorded already (a resume); another report is refused.
CREATE FUNCTION install.complete(release_id uuid, report jsonb, report_text text, operator text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r  install.release;
  rp install.report;
BEGIN
  SELECT * INTO rp FROM install.report x WHERE x.release_id = complete.release_id;
  IF FOUND THEN
    IF rp.report = complete.report AND rp.text = complete.report_text THEN
      RETURN false;
    END IF;
    RAISE EXCEPTION 'install: release % has another install report', complete.release_id USING ERRCODE = 'PF035', HINT = 'reported';
  END IF;
  SELECT * INTO r FROM install.release x WHERE x.id = complete.release_id FOR UPDATE;
  IF NOT FOUND OR r.kind <> 'install' THEN
    RAISE EXCEPTION 'install: no install release record %', complete.release_id USING ERRCODE = 'PF035', HINT = 'not_found';
  END IF;
  IF r.finished_at IS NOT NULL AND r.outcome <> 'succeeded' THEN
    RAISE EXCEPTION 'install: release record % ended %', r.id, r.outcome USING ERRCODE = 'PF035', HINT = 'release_finished';
  END IF;
  PERFORM install.record_report(complete.release_id, complete.report, complete.report_text);
  IF r.finished_at IS NULL THEN
    PERFORM install.finish_release(r.id, 'succeeded');
  END IF;
  PERFORM install.set_state('open', 'installed', complete.operator);
  PERFORM install.emit('install.completed', complete.operator, 'install_release:' || r.id,
    jsonb_build_object('release', r.release, 'release_id', r.id::text,
      'report_digest', encode(sha256(convert_to(complete.report::text, 'UTF8')), 'hex')));
  RETURN true;
END $$;

-- As 0170, and an attestation is recorded as such (AC-09).
CREATE OR REPLACE FUNCTION install.record_decision(key text, value jsonb, attested boolean, reason text, operator text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE d install.decision;
BEGIN
  PERFORM install.refuse_secrets('decision', value);
  SELECT * INTO d FROM install.decision x WHERE x.key = record_decision.key;
  IF FOUND THEN
    IF d.value IS DISTINCT FROM record_decision.value OR d.attested IS DISTINCT FROM coalesce(record_decision.attested, false) THEN
      RAISE EXCEPTION 'install: decision % is already recorded with another value', key USING ERRCODE = 'PF035', HINT = 'decided';
    END IF;
    RETURN false;
  END IF;
  INSERT INTO install.decision (key, value, attested, reason, operator)
  VALUES (record_decision.key, record_decision.value, coalesce(record_decision.attested, false), nullif(btrim(record_decision.reason), ''), btrim(operator));
  PERFORM install.emit('install.decision_recorded', operator, 'install_decision:' || key,
    jsonb_build_object('key', key, 'attested', CASE WHEN coalesce(record_decision.attested, false) THEN 'true' ELSE 'false' END));
  IF coalesce(record_decision.attested, false) THEN
    PERFORM install.emit('install.attested', operator, 'install_decision:' || key, jsonb_build_object('key', key));
  END IF;
  RETURN true;
END $$;

-- As 0170, and every change is published (iam.install.state_changed) so
-- that services stop using the state they cached.
CREATE OR REPLACE FUNCTION install.set_state(new_state text, reason text, operator text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE i install.installation;
BEGIN
  IF btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'install: a state move names its operator' USING ERRCODE = 'PF035', HINT = 'operator';
  END IF;
  SELECT * INTO i FROM install.installation FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'install: no installation is recorded' USING ERRCODE = 'PF035', HINT = 'not_installed';
  END IF;
  IF i.state = new_state THEN
    RETURN i.state;
  END IF;
  UPDATE install.installation SET state = new_state, reason = nullif(btrim(set_state.reason), ''), since = now();
  INSERT INTO iam.event_outbox (topic, payload)
  VALUES ('iam.install.state_changed', jsonb_build_object('state', new_state, 'previous', i.state));
  RETURN new_state;
END $$;

REVOKE ALL ON FUNCTION install.begin_install(uuid, text, text, text, text, text, text), install.complete(uuid, jsonb, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.begin_install(uuid, text, text, text, text, text, text), install.complete(uuid, jsonb, text, text) TO app_migrator;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;
