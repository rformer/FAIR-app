-- F-014 T-29 (F-014-AC-46; design §3.13): the exports reference the
-- component definition of the release the installation runs.
--
--   * install.begin_install gains the release's component definition
--     digest (the SHA-256 of the package's
--     compliance/component-definition.json, listed in the signed package
--     manifest), recorded in install.release.component_definition_digest;
--     the seven-argument form records none and remains for older
--     installers.
--   * install.running_release() for app_posture: the release of the latest
--     succeeded release record (install, upgrade, rollback or restore)
--     with its component definition digest, as jsonb
--     {version, component_definition_digest}; NULL before one finished.
--     The Assessment Results and POA&M exports put both in their
--     back-matter resource for the component definition.

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

CREATE FUNCTION install.begin_install(installation_id uuid, customer_id text, mode text, release text, manifest_digest text,
  package_digest text, component_definition_digest text, operator text) RETURNS uuid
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
  RETURN install.start_release(begin_install.release, 'install', begin_install.manifest_digest, begin_install.package_digest,
    begin_install.component_definition_digest, begin_install.operator);
END $$;

CREATE OR REPLACE FUNCTION install.begin_install(installation_id uuid, customer_id text, mode text, release text, manifest_digest text,
  package_digest text, operator text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT install.begin_install(installation_id, customer_id, mode, release, manifest_digest, package_digest, NULL::text, operator);
$$;

CREATE FUNCTION install.running_release() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object('version', r.release, 'component_definition_digest', r.component_definition_digest))
  FROM install.release r
  WHERE r.outcome = 'succeeded'
  ORDER BY r.finished_at DESC, r.started_at DESC LIMIT 1;
$$;

REVOKE ALL ON FUNCTION install.begin_install(uuid, text, text, text, text, text, text, text), install.running_release() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.begin_install(uuid, text, text, text, text, text, text, text) TO app_migrator;
GRANT EXECUTE ON FUNCTION install.running_release() TO app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;
