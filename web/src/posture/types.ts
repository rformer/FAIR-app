// Response shapes of the Posture API (api/openapi/posture.yaml).

export const API = "/api/v1/posture";

export type Json = unknown;

export interface RegistryEntry {
  key: string;
  type: string;
  direction: string;
  bu_scopable: boolean;
  owner_feature: string;
  params: string[];
  controls: string[];
  value: Json;
  source: string;
  profile_default: Json;
  bound: Json;
  deviation: "in_bounds" | "exception" | "out_of_bounds" | "below_floor" | "unbound";
  exception_id?: string;
  exception_expires?: string;
}

export interface Profile {
  id: string;
  version: string;
  name: string;
  family: string;
  kind: string;
  status: string;
  label_deviates: boolean;
  active: boolean;
  base_profile_id?: string;
  base_version?: string;
}

export interface ExceptionRow {
  exception_id: string;
  key: string;
  bu_id?: string;
  overlay: boolean;
  value: Json;
  bound_at_creation: Json;
  justification: string;
  owner_id: string;
  approved_by: string;
  created_at: string;
  expires_at: string;
  renewed_from?: string;
  state: string;
}

export interface Conflict {
  conflict_id: string;
  key: string;
  bu_id?: string;
  current: Json;
  new_bound: Json;
  below_floor: boolean;
  resolution: string;
}

export interface PendingSwitch {
  switch_id: string;
  from: string;
  target: string;
  loosening: boolean;
  approval_id: string;
  unresolved: number;
  conflicts: Conflict[];
}

export interface Finding {
  finding_id: string;
  kind: string;
  check_id: string;
  severity: string;
  controls: string[];
  subject: string;
  detail: Json;
  remediation: string;
  status: string;
  first_seen: string;
  last_seen: string;
  acknowledged_by?: string;
  acknowledged_at?: string;
  acknowledge_reason?: string;
  resolved_at?: string;
}

export interface CheckAssessment {
  check_id: string;
  title: string;
  controls: string[];
  assessed: boolean;
  reason?: string;
}

export interface K8sAccess {
  state: string;
  permissions_digest: string | null;
  current_permissions_digest: string;
  decided_by: string | null;
  decided_at: string | null;
  reason: string | null;
  deployment_mode: string;
  last_report: string | null;
  warning: string;
  checks: CheckAssessment[];
}

/** F-002 T-11 (AC-14): the audit trail's verification status (GET /audit-trail). */
export interface AuditTrailStatus {
  state: "never" | "failed" | "overdue" | "ok";
  last_run: {
    id: number;
    kind: "incremental" | "full";
    finished_at: string;
    ok: boolean;
    to_seq: number | null;
    to_segment: number | null;
    failed_at_seq: number | null;
    failed_at_segment: number | null;
    detail: string | null;
  } | null;
  last_full: { id: number; finished_at: string; ok: boolean; to_seq: number | null; to_segment: number | null } | null;
  last_verified_at: string | null;
  verified_through_seq: number | null;
  head_seq: number;
  open_segment: number | null;
  intake_waiting: number;
  checkpoint_copies_waiting: number;
  /** SIEM destinations (F-002 T-16, AC-23): address null once cleared. */
  destinations: {
    name: string;
    kind: string;
    address: string | null;
    last_seq: number;
    backlog: number;
    oldest_waiting_at: string | null;
    backlog_alert: boolean;
    last_sent_at: string | null;
    last_error: string | null;
  }[];
  /** Audit storage against its quota (F-002 T-20, AC-30); null until measured. */
  storage: { quota: number; used: number; percent: number; level: "ok" | "warning" | "critical" | "full"; measured_at: string } | null;
}

// F-014 T-32 (AC-13, AC-55): the installation's status.

/** A finding in an install report's preflight run. */
export interface ReportFinding {
  check: string;
  subject: string;
  severity: string;
  hard_floor: boolean;
  overridden: boolean;
  note?: string;
}

/** fair.install-report.v1 (docs/formats/fair-install-report-v1.md). */
export interface InstallReport {
  format: string;
  release: string;
  manifest_digest: string;
  package_digest?: string;
  installation_id: string;
  customer_id: string;
  mode: string;
  profile: string;
  operator: string;
  started: string;
  finished: string;
  decisions: { key: string; value: Json; attested: boolean; status: string; reason?: string }[];
  preflight: {
    run_id: string;
    purpose: string;
    result: string;
    digest: string;
    started: string;
    finished: string;
    failures: ReportFinding[];
    not_assessed: ReportFinding[];
  }[];
  overrides: { check: string; subject: string; reason: string; applied: boolean; refusal?: string; deployment_exception?: string }[];
  provisioned: { step: string; items: string[] }[];
  steps: { step: string; started?: string; finished?: string; seconds: number }[];
  attestations: { key: string; reason: string; status: string }[];
}

export interface InstallRelease {
  id: string;
  release: string;
  kind: "install" | "upgrade" | "rollback" | "restore";
  manifest_digest: string;
  package_digest: string | null;
  component_definition_digest: string | null;
  operator: string;
  started_at: string;
  finished_at: string | null;
  outcome: string | null;
  report: InstallReport | null;
  report_text: string | null;
}

export interface InstallDecision {
  key: string;
  value: Json;
  attested: boolean;
  reason: string | null;
  operator: string;
  recorded_at: string;
}

/** GET /installation. */
export interface InstallationStatus {
  state: string;
  installation: { installation_id: string; customer_id: string; mode: string; state: string; reason: string | null; since: string } | null;
  decisions: InstallDecision[];
  releases: InstallRelease[];
}

/** GET /license (F-014 T-21). */
export interface LicenseStatus {
  state: "valid" | "expiring" | "grace" | "limited" | "none";
  installation_id: string | null;
  mode: string | null;
  license: {
    license_id: string;
    customer: { id: string; name: string };
    installation_id: string;
    modes: string[];
    issued_at: string;
    not_before: string;
    not_after: string;
    updates_until: string;
    named_users: number | null;
    grace_ends: string;
    days_left: number;
    key_id: string;
    digest: string;
    installed_at: string;
    installed_by: string;
    events: { kind: string; at: string }[];
  } | null;
  history: {
    license_id: string;
    not_before: string;
    not_after: string;
    digest: string;
    installed_at: string;
    installed_by: string;
    superseded_at: string | null;
  }[];
}

export interface BackupSet {
  set_id: string;
  purpose: "data" | "keys";
  origin: "manual" | "scheduled";
  destination: string;
  release: string;
  operator: string;
  state: "running" | "verified" | "failed";
  point_in_time: string | null;
  components: { name: string; kind: string }[] | null;
  manifest_digest: string | null;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

/** GET /backups. */
export interface BackupsStatus {
  freshness: { state: "fresh" | "stale" | "none"; max_age_hours: number; age_hours: number | null };
  newest_verified: BackupSet | null;
  newest_key_snapshot: BackupSet | null;
  last_scheduled: BackupSet | null;
  failed: number;
  sets: BackupSet[];
}

/** A deployment exception (F-014 T-16): a preflight override. */
export interface DeploymentException {
  exception_id: string;
  check_id: string;
  check_source: string;
  subject: string;
  severity: string;
  controls: string[];
  reason: string;
  operator?: string;
  preflight_run?: string;
  release?: string;
  owner_id: string;
  approved_by: string;
  created_at: string;
  expires_at: string;
  renewed_from?: string;
  state: "active" | "expired" | "renewed" | "superseded";
  recheck_requested_at?: string;
  recheck?: "pending" | "passed" | "failing" | "unverified";
}

/** GET /preflight. */
export interface PreflightStatus {
  runs: {
    run_id: string;
    release: string;
    purpose: string;
    started_at: string;
    finished_at: string;
    result: string;
    digest: string;
    recorded_at: string;
  }[];
  deployment_exceptions: DeploymentException[];
}
