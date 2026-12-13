-- F-014 T-25 (F-014-AC-41; design §3.11): backup freshness.
--
--   * install.backup_freshness() (install_definer, for posture_definer):
--     the installation's mode and the time it was recorded, the newest
--     verified data set (its point in time T), and the newest finished
--     scheduled data run (verified or failed, with the failure's reason,
--     which fail_backup already keeps free of secrets). Key snapshots are
--     not data backups and never count; running sets are not finished.
--   * posture.backup_scan() (posture_definer, for app_posture): the drift
--     check backup_freshness, which the drift engine (posture.Drift) runs
--     beside posture.drift_scan and records as app findings:
--       - backup:newest_verified (high; CP-9, CP-10) while the newest
--         verified data set's T, or with none the installation's record,
--         is older than backup.max_age_hours (the value in force; 24 when
--         the active profile does not bind it);
--       - backup:last_scheduled_run (high; CP-9, CP-10) while the newest
--         finished scheduled run failed.
--     Each resolves once its condition no longer holds. Nothing is
--     reported before an installation is recorded, nor in SaaS, whose
--     backups are the platform's own (F-012).
--   High findings reach the holders of drift.acknowledge (the Platform
--   Admins) through posture.finding_outbox and F-009 (finding.opened).

GRANT CREATE ON SCHEMA install TO install_definer;
SET ROLE install_definer;

CREATE FUNCTION install.backup_freshness()
RETURNS TABLE (mode text, installed_at timestamptz, newest_set uuid, newest_point timestamptz,
               last_scheduled uuid, last_scheduled_state text, last_scheduled_at timestamptz, last_scheduled_error text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.mode, i.created_at, n.set_id, n.point_in_time, s.set_id, s.state, s.finished_at, left(s.error, 500)
  FROM install.installation i
  LEFT JOIN LATERAL (
    SELECT b.set_id, b.point_in_time FROM install.backup b
    WHERE b.purpose = 'data' AND b.state = 'verified'
    ORDER BY b.point_in_time DESC, b.set_id LIMIT 1) n ON true
  LEFT JOIN LATERAL (
    SELECT b.set_id, b.state, b.finished_at, b.error FROM install.backup b
    WHERE b.purpose = 'data' AND b.origin = 'scheduled' AND b.state <> 'running'
    ORDER BY b.started_at DESC, b.set_id LIMIT 1) s ON true;
$$;

REVOKE ALL ON FUNCTION install.backup_freshness() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install.backup_freshness() TO posture_definer;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA install FROM install_definer;

GRANT CREATE ON SCHEMA posture TO posture_definer;
SET ROLE posture_definer;

CREATE FUNCTION posture.backup_scan()
RETURNS TABLE (check_id text, severity text, controls text[], subject text, detail jsonb, remediation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
  f       record;
  v       jsonb;
  max_age integer := 24;
  since   timestamptz;
BEGIN
  SELECT * INTO f FROM install.backup_freshness();
  IF NOT FOUND OR f.mode = 'saas' THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM posture.active_profile a
             JOIN posture.profile_value pv ON pv.profile_id = a.profile_id AND pv.version = a.version
             WHERE pv.key = 'backup.max_age_hours') THEN
    v := posture.current_value('backup.max_age_hours', NULL);
    IF jsonb_typeof(v) = 'number' THEN
      max_age := (v #>> '{}')::integer;
    END IF;
  END IF;
  since := coalesce(f.newest_point, f.installed_at);
  IF since < now() - make_interval(hours => max_age) THEN
    check_id := 'backup_freshness'; severity := 'high'; controls := ARRAY['CP-9', 'CP-10'];
    subject := 'backup:newest_verified';
    detail := jsonb_build_object('key', 'backup.max_age_hours', 'max_age_hours', max_age, 'newest_set_id', f.newest_set,
                                 'newest_point_in_time', f.newest_point, 'since', since);
    remediation := CASE WHEN f.newest_set IS NULL
      THEN 'No verified backup set exists. Take one (fairctl backup run) and schedule them (fairctl backup schedule) within backup.max_age_hours.'
      ELSE 'The newest verified backup set is older than backup.max_age_hours. Check the fair-backup CronJob and its destination, then take a set (fairctl backup run).' END;
    RETURN NEXT;
  END IF;
  IF f.last_scheduled_state = 'failed' THEN
    check_id := 'backup_freshness'; severity := 'high'; controls := ARRAY['CP-9', 'CP-10'];
    subject := 'backup:last_scheduled_run';
    detail := jsonb_build_object('set_id', f.last_scheduled, 'failed_at', f.last_scheduled_at, 'error', f.last_scheduled_error);
    remediation := 'The last scheduled backup run failed. Read its error (fairctl backup list), fix the cause, and take a set (fairctl backup run); the finding resolves when the next scheduled run is verified.';
    RETURN NEXT;
  END IF;
END $$;

REVOKE ALL ON FUNCTION posture.backup_scan() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION posture.backup_scan() TO app_posture;

RESET ROLE;
SET LOCAL ROLE fair_owner;
REVOKE CREATE ON SCHEMA posture FROM posture_definer;
