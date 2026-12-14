-- F-014 T-32 (F-014-AC-13, AC-55; design §3.16, §6.1): the install report
-- as text on the Posture page.
--
--   * install.report_texts() for app_posture: each release record's
--     install report as plain text (fairctl's fair-install-report.txt, kept
--     in install.report.text), so GET /api/v1/posture/installation offers
--     the report as text beside the JSON that install.status() gives. No
--     value in it is secret (install.record_report refuses one).

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

CREATE FUNCTION install.report_texts() RETURNS TABLE (release_id uuid, text text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT rp.release_id, rp.text FROM install.report rp ORDER BY rp.recorded_at DESC, rp.release_id;
$$;

REVOKE ALL ON FUNCTION install.report_texts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.report_texts() TO app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;
