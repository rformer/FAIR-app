import { useState } from "react";
import { Button, Dialog, DialogTrigger, FieldError, Form, Heading, Label, Modal, TextArea, TextField } from "react-aria-components";
import { ApiError, describe, send } from "../api";
import { Badge, ReasonAction, Section, Status, type Loaded, type Tone } from "../components";
import { auditHref, date, show } from "../links";
import {
  API,
  type BackupSet,
  type BackupsStatus,
  type DeploymentException,
  type InstallationStatus,
  type InstallRelease,
  type LicenseStatus,
  type PreflightStatus,
} from "./types";

// F-014 T-32 (AC-13, AC-55; design §3.16): the installation's status on the
// Posture page: the install report and attested facts, the licence (and
// installing a renewed one), backups and preflight. Status is always text;
// colour only reinforces it.

/** A time to the minute, in UTC. */
export function when(s: string | null | undefined): string {
  if (!s) return "—";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? s : `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function short(digest: string | null | undefined): string {
  return digest ? `${digest.slice(0, 12)}…` : "—";
}

/** Saves text as a file the browser downloads. */
function save(name: string, type: string, text: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(a.href);
}

const installState: Record<string, [string, Tone]> = {
  installing: ["Installing", "warn"],
  open: ["Open", "ok"],
  upgrading: ["Upgrading", "warn"],
  restoring: ["Restoring", "warn"],
  closed: ["Closed", "bad"],
  decommissioning: ["Decommissioning", "bad"],
};

export function InstallationSection({ status }: { status: Loaded<InstallationStatus> }) {
  return (
    <Section
      id="installation"
      title="Installation"
      intro="How this installation was installed: the release, every decision, what the administrator attested and the install report fairctl recorded."
    >
      <Status loaded={status}>
        {(s) => {
          if (!s.installation) return <p>No installation is recorded: this platform was not installed with fairctl.</p>;
          const i = s.installation;
          const [label, tone] = installState[i.state] ?? [i.state, "muted"];
          const attested = s.decisions.filter((d) => d.attested);
          return (
            <>
              <div className="table-wrap">
                <table className="data">
                  <caption className="sr-only">The installation</caption>
                  <tbody>
                    <tr><th scope="row">Installation identifier</th><td className="mono">{i.installation_id}</td></tr>
                    <tr><th scope="row">Customer</th><td className="mono">{i.customer_id}</td></tr>
                    <tr><th scope="row">Deployment mode</th><td>{i.mode}</td></tr>
                    <tr>
                      <th scope="row">State</th>
                      <td><Badge tone={tone}>{label}</Badge> since {when(i.since)}{i.reason ? <> ({i.reason})</> : null}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <h3>Attested facts</h3>
              {attested.length === 0 ? (
                <p>Nothing was attested: every fact was verified on the cluster.</p>
              ) : (
                <ul aria-label="Attested facts">
                  {attested.map((d) => (
                    <li key={d.key}>
                      <span className="mono">{d.key}</span> <Badge tone="warn">Attested, not verified</Badge>
                      {d.reason ? <> “{d.reason}”</> : null} ({d.operator}, {date(d.recorded_at)})
                    </li>
                  ))}
                </ul>
              )}
              <h3>Decisions</h3>
              <div className="table-wrap">
                <table className="data">
                  <caption className="sr-only">Every decision recorded at install</caption>
                  <thead>
                    <tr><th scope="col">Decision</th><th scope="col">Value</th><th scope="col">Status</th><th scope="col">Recorded</th></tr>
                  </thead>
                  <tbody>
                    {s.decisions.map((d) => (
                      <tr key={d.key}>
                        <th scope="row" className="mono">{d.key}</th>
                        <td className="mono wrap">{show(d.value)}</td>
                        <td>{d.attested ? <Badge tone="warn">Attested, not verified</Badge> : "Decided"}</td>
                        <td>{d.operator}, {date(d.recorded_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <h3>Releases</h3>
              <div className="table-wrap">
                <table className="data">
                  <caption className="sr-only">Release records, newest first</caption>
                  <thead>
                    <tr>
                      <th scope="col">Release</th><th scope="col">Kind</th><th scope="col">Outcome</th><th scope="col">Finished</th>
                      <th scope="col">Operator</th><th scope="col">Manifest digest</th><th scope="col">Links</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.releases.map((r) => (
                      <tr key={r.id}>
                        <th scope="row">{r.release}</th>
                        <td>{r.kind}</td>
                        <td>
                          {r.outcome ? <Badge tone={r.outcome === "succeeded" ? "ok" : "bad"}>{r.outcome}</Badge> : <Badge tone="warn">running</Badge>}
                        </td>
                        <td>{when(r.finished_at)}</td>
                        <td>{r.operator}</td>
                        <td className="mono" title={r.manifest_digest}>{short(r.manifest_digest)}</td>
                        <td><a href={auditHref(`install_release:${r.id}`)}>Audit history<span className="sr-only"> of release {r.release}</span></a></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {s.releases.filter((r) => r.report).map((r) => <InstallReportView key={r.id} release={r} />)}
            </>
          );
        }}
      </Status>
    </Section>
  );
}

function InstallReportView({ release }: { release: InstallRelease }) {
  const rep = release.report!;
  const heading = `Install report of ${rep.release}`;
  return (
    <section aria-label={heading} className="report">
      <h3>{heading}</h3>
      <p>
        Installed by {rep.operator} from {when(rep.started)} to {when(rep.finished)}, mode {rep.mode}, profile {rep.profile}. Package digest{" "}
        <span className="mono">{short(rep.package_digest)}</span>.
      </p>
      <div className="actions">
        <Button onPress={() => save(`fair-install-report-${rep.release}.json`, "application/json", JSON.stringify(rep, null, 2))}>
          Download the report as JSON
        </Button>
        {release.report_text ? (
          <Button onPress={() => save(`fair-install-report-${rep.release}.txt`, "text/plain", release.report_text!)}>Download the report as text</Button>
        ) : null}
      </div>
      <h4>Preflight at install</h4>
      {rep.preflight.length === 0 ? <p>No preflight run is in the report.</p> : null}
      {rep.preflight.map((p) => (
        <div key={p.run_id}>
          <p>
            Run <span className="mono">{p.run_id}</span> ({p.purpose}): <Badge tone={resultTone[p.result] ?? "muted"}>{resultLabel[p.result] ?? p.result}</Badge>
          </p>
          {p.failures.length + p.not_assessed.length > 0 ? (
            <ul>
              {p.failures.map((f, i) => (
                <li key={`f${i}`}>
                  Failed: <span className="mono">{f.check}</span> on <span className="mono">{f.subject}</span> ({f.severity})
                  {f.hard_floor ? " on the hard floor" : f.overridden ? ", overridden" : ""}
                  {f.note ? `: ${f.note}` : ""}
                </li>
              ))}
              {p.not_assessed.map((f, i) => (
                <li key={`n${i}`}>
                  Not assessed: <span className="mono">{f.check}</span> on <span className="mono">{f.subject}</span>{f.note ? `: ${f.note}` : ""}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ))}
      <h4>Overrides</h4>
      {rep.overrides.length === 0 ? (
        <p>None.</p>
      ) : (
        <ul>
          {rep.overrides.map((o, i) => (
            <li key={i}>
              <span className="mono">{o.check}</span> on <span className="mono">{o.subject}</span>: {o.applied ? <>applied (“{o.reason}”)</> : <>not applied: {o.refusal}</>}
            </li>
          ))}
        </ul>
      )}
      <h4>Provisioned</h4>
      {rep.provisioned.length === 0 ? (
        <p>Nothing recorded.</p>
      ) : (
        <ul>
          {rep.provisioned.map((p, i) => (
            <li key={i}>
              {p.step}: {p.items.join(", ")}
            </li>
          ))}
        </ul>
      )}
      {release.report_text ? (
        <details>
          <summary>The report as text</summary>
          <pre className="report-text" tabIndex={0} aria-label={`${heading} as text`}>
            {release.report_text}
          </pre>
        </details>
      ) : null}
    </section>
  );
}

const resultLabel: Record<string, string> = { passed: "Passed", passed_with_overrides: "Passed with overrides", refused: "Refused" };
const resultTone: Record<string, Tone> = { passed: "ok", passed_with_overrides: "warn", refused: "bad" };

const licenseState: Record<LicenseStatus["state"], [string, Tone, string]> = {
  valid: ["Valid", "ok", ""],
  expiring: ["Expiring", "warn", "The licence ends within 60 days. Install a renewed licence before it ends."],
  grace: ["Grace period", "warn", "The licence has ended. After the 30-day grace period new work is limited; security functions never are."],
  limited: [
    "Limited",
    "bad",
    "The licence and its grace period have ended: new scenarios, analyses, imports and report schedules are refused until a renewed licence is installed. Security functions continue.",
  ],
  none: ["No licence", "muted", ""],
};

export function LicenceSection({ status }: { status: Loaded<LicenseStatus> }) {
  return (
    <Section id="licence" title="Licence" intro="The licence is verified offline against this installation; it never stops a security function.">
      <Status loaded={status}>
        {(s) => {
          const [label, tone, note] = licenseState[s.state];
          const l = s.license;
          return (
            <>
              <p>
                <Badge tone={tone}>{label}</Badge>
                {l ? <> {l.days_left >= 0 ? `${l.days_left} days left` : `ended ${-l.days_left} days ago`}.</> : null}{" "}
                <a href={auditHref("license")}>Audit history</a>
              </p>
              {note ? <p className={s.state === "limited" ? "banner" : undefined}>{note}</p> : null}
              {l ? (
                <div className="table-wrap">
                  <table className="data">
                    <caption className="sr-only">The current licence</caption>
                    <tbody>
                      <tr><th scope="row">Licence</th><td className="mono">{l.license_id}</td></tr>
                      <tr><th scope="row">Customer</th><td>{l.customer.name} <span className="mono muted">({l.customer.id})</span></td></tr>
                      <tr><th scope="row">Installation identifier</th><td className="mono">{l.installation_id}</td></tr>
                      <tr><th scope="row">Modes</th><td>{l.modes.join(", ")}</td></tr>
                      <tr><th scope="row">Valid from</th><td>{date(l.not_before)}</td></tr>
                      <tr><th scope="row">Valid until</th><td>{date(l.not_after)}</td></tr>
                      <tr><th scope="row">Grace period ends</th><td>{date(l.grace_ends)}</td></tr>
                      <tr><th scope="row">Updates until</th><td>{l.updates_until}</td></tr>
                      <tr><th scope="row">Named users</th><td>{l.named_users ?? "Not stated"}</td></tr>
                      <tr><th scope="row">Installed</th><td>{when(l.installed_at)} by {l.installed_by}</td></tr>
                      <tr><th scope="row">Digest</th><td className="mono" title={l.digest}>{short(l.digest)}</td></tr>
                    </tbody>
                  </table>
                </div>
              ) : (
                <p>No licence is installed.</p>
              )}
              {s.installation_id ? <LicenceInstall onInstalled={status.reload} /> : null}
              {s.history.length > 1 ? (
                <div className="table-wrap">
                  <table className="data">
                    <caption>Licences installed</caption>
                    <thead>
                      <tr><th scope="col">Licence</th><th scope="col">Valid</th><th scope="col">Installed</th><th scope="col">Replaced</th></tr>
                    </thead>
                    <tbody>
                      {s.history.map((h) => (
                        <tr key={`${h.license_id}/${h.installed_at}`}>
                          <th scope="row" className="mono">{h.license_id}</th>
                          <td>{date(h.not_before)} to {date(h.not_after)}</td>
                          <td>{when(h.installed_at)} by {h.installed_by}</td>
                          <td>{h.superseded_at ? when(h.superseded_at) : "Current"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </>
          );
        }}
      </Status>
    </Section>
  );
}

/** Installing a renewed licence file (license.manage, with a reason). */
function LicenceInstall({ onInstalled }: { onInstalled: () => void }) {
  const [file, setFile] = useState<unknown>();
  const [error, setError] = useState<string>();
  const [done, setDone] = useState<string>();
  const [busy, setBusy] = useState(false);
  return (
    <>
      <DialogTrigger
        onOpenChange={() => {
          setError(undefined);
          setFile(undefined);
        }}
      >
        <Button>Install a renewed licence</Button>
        <Modal isDismissable>
          <Dialog>
            {({ close }) => (
              <Form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const reason = String(new FormData(e.currentTarget).get("reason") ?? "").trim();
                  if (!file) {
                    setError("Choose the licence file (fair.license-file.v1).");
                    return;
                  }
                  if (!reason) {
                    setError("A reason is required.");
                    return;
                  }
                  setBusy(true);
                  try {
                    const res = await send<{ outcome: string; status: LicenseStatus }>("PUT", `${API}/license`, { license_file: file, reason });
                    setDone(
                      res.outcome === "unchanged"
                        ? "That licence is already installed: nothing changed."
                        : `Licence ${res.status.license?.license_id ?? ""} installed; it applies at once.`,
                    );
                    close();
                    onInstalled();
                  } catch (err) {
                    // Without license.manage the API answers as if the route did not exist.
                    const denied = err instanceof ApiError && (err.status === 403 || err.status === 404);
                    setError(denied ? "Installing a licence needs the license.manage permission." : describe(err));
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <Heading slot="title">Install a renewed licence</Heading>
                <p>The file is verified offline against this installation and its mode before it is installed. Installing needs the license.manage permission.</p>
                <div className="field">
                  <label htmlFor="licence-file">Licence file (fair.license-file.v1)</label>
                  <input
                    id="licence-file"
                    type="file"
                    accept="application/json,.json"
                    onChange={async (e) => {
                      setError(undefined);
                      const f = e.target.files?.[0];
                      if (!f) return setFile(undefined);
                      try {
                        setFile(JSON.parse(await f.text()));
                      } catch {
                        setFile(undefined);
                        setError("The file is not a licence file: it is not JSON.");
                      }
                    }}
                  />
                </div>
                <TextField name="reason" isRequired>
                  <Label>Reason</Label>
                  <TextArea rows={3} />
                  <FieldError />
                </TextField>
                {error ? (
                  <p role="alert" className="error-text">
                    {error}
                  </p>
                ) : null}
                <div className="actions">
                  <Button type="submit" className="react-aria-Button primary" isDisabled={busy}>
                    Install the licence
                  </Button>
                  <Button slot="close">Cancel</Button>
                </div>
              </Form>
            )}
          </Dialog>
        </Modal>
      </DialogTrigger>
      <div aria-live="polite">{done ? <p role="status">{done}</p> : null}</div>
    </>
  );
}

const freshness: Record<BackupsStatus["freshness"]["state"], [string, Tone]> = {
  fresh: ["Fresh", "ok"],
  stale: ["Stale", "bad"],
  none: ["No verified backup", "bad"],
};

const setState: Record<BackupSet["state"], [string, Tone]> = {
  running: ["Running", "info"],
  verified: ["Verified", "ok"],
  failed: ["Failed", "bad"],
};

export function BackupsSection({ status }: { status: Loaded<BackupsStatus> }) {
  return (
    <Section
      id="backups"
      title="Backups"
      intro="Backup sets fairctl and the fair-backup schedule wrote, each verified after writing. Key store snapshots are kept apart from data."
    >
      <Status loaded={status}>
        {(s) => {
          const [label, tone] = freshness[s.freshness.state];
          const nv = s.newest_verified;
          const sched = s.last_scheduled;
          return (
            <>
              <p>
                <Badge tone={tone}>{label}</Badge>{" "}
                {nv ? (
                  <>
                    The newest verified set restores to {when(nv.point_in_time)} ({s.freshness.age_hours} hours ago)
; the limit is {s.freshness.max_age_hours} hours (backup.max_age_hours).
                  </>
                ) : (
                  <>No data backup has been written and verified.</>
                )}
              </p>
              {sched?.state === "failed" ? (
                <p role="alert" className="banner">
                  The last scheduled backup, started {when(sched.started_at)}, failed: {sched.error}
                </p>
              ) : null}
              <div className="table-wrap">
                <table className="data">
                  <caption className="sr-only">Backup summary</caption>
                  <tbody>
                    <tr>
                      <th scope="row">Schedule</th>
                      <td>
                        {sched ? (
                          <>
                            Last scheduled run {when(sched.finished_at)}: <Badge tone={setState[sched.state][1]}>{setState[sched.state][0]}</Badge>
                          </>
                        ) : (
                          "No scheduled run is recorded (fairctl backup schedule creates the fair-backup CronJob)."
                        )}
                      </td>
                    </tr>
                    <tr><th scope="row">Newest key store snapshot</th><td>{s.newest_key_snapshot ? when(s.newest_key_snapshot.finished_at) : "None"}</td></tr>
                    <tr><th scope="row">Failed sets among those listed</th><td>{s.failed}</td></tr>
                  </tbody>
                </table>
              </div>
              {s.sets.length > 0 ? (
                <div className="table-wrap">
                  <table className="data">
                    <caption>Backup sets, newest first</caption>
                    <thead>
                      <tr>
                        <th scope="col">Set</th><th scope="col">Kind</th><th scope="col">State</th><th scope="col">Point in time</th>
                        <th scope="col">Destination</th><th scope="col">Run by</th><th scope="col">Links</th>
                      </tr>
                    </thead>
                    <tbody>
                      {s.sets.map((b) => (
                        <tr key={b.set_id}>
                          <th scope="row" className="mono" title={b.set_id}>{b.set_id.slice(0, 8)}</th>
                          <td>{b.purpose === "keys" ? "Key store snapshot" : "Data"}, {b.origin}</td>
                          <td>
                            <Badge tone={setState[b.state][1]}>{setState[b.state][0]}</Badge>
                            {b.error ? <div className="wrap">{b.error}</div> : null}
                          </td>
                          <td>{when(b.point_in_time)}</td>
                          <td className="mono">{b.destination}</td>
                          <td>{b.operator}</td>
                          <td><a href={auditHref(`backup:${b.set_id}`)}>Audit history<span className="sr-only"> of set {b.set_id}</span></a></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </>
          );
        }}
      </Status>
    </Section>
  );
}

const recheckLabel: Record<string, string> = {
  pending: "re-check pending",
  passed: "re-check passed",
  failing: "re-check failing",
  unverified: "not re-checked",
};

export function PreflightSection({ status }: { status: Loaded<PreflightStatus> }) {
  return (
    <Section
      id="preflight"
      title="Preflight"
      intro="Preflight checks the cluster and dependencies before every install and upgrade. An override below the hard floor is never allowed; others become deployment exceptions that expire."
    >
      <Status loaded={status}>
        {(s) => (
          <>
            {s.runs.length === 0 ? (
              <p>No preflight run is recorded.</p>
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <caption>Preflight runs, newest first</caption>
                  <thead>
                    <tr><th scope="col">Run</th><th scope="col">Purpose</th><th scope="col">Release</th><th scope="col">Finished</th><th scope="col">Result</th><th scope="col">Report digest</th></tr>
                  </thead>
                  <tbody>
                    {s.runs.map((r) => (
                      <tr key={r.run_id}>
                        <th scope="row" className="mono" title={r.run_id}>{r.run_id.slice(0, 8)}</th>
                        <td>{r.purpose}</td>
                        <td>{r.release}</td>
                        <td>{when(r.finished_at)}</td>
                        <td><Badge tone={resultTone[r.result] ?? "muted"}>{resultLabel[r.result] ?? r.result}</Badge></td>
                        <td className="mono" title={r.digest}>{short(r.digest)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <h3>Deployment exceptions</h3>
            {s.deployment_exceptions.length === 0 ? (
              <p>No preflight check was overridden.</p>
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <caption className="sr-only">Deployment exceptions: preflight overrides</caption>
                  <thead>
                    <tr>
                      <th scope="col">Check</th><th scope="col">Severity</th><th scope="col">Reason</th><th scope="col">Expires</th>
                      <th scope="col">State</th><th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.deployment_exceptions.map((d) => (
                      <DeploymentRow key={d.exception_id} d={d} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </Status>
    </Section>
  );
}

function DeploymentRow({ d }: { d: DeploymentException }) {
  const [requested, setRequested] = useState<string>();
  const renewable = d.state === "active" || (d.state === "expired" && d.recheck !== "passed");
  return (
    <tr>
      <th scope="row">
        <span className="mono">{d.check_id}</span>
        <br />
        <span className="mono muted">{d.subject}</span>
      </th>
      <td><Badge tone={d.severity === "high" || d.severity === "critical" ? "bad" : "warn"}>{d.severity}</Badge></td>
      <td>{d.reason}{d.operator ? <> ({d.operator})</> : null}</td>
      <td>{date(d.expires_at)}</td>
      <td>
        <Badge tone={d.state === "active" ? "warn" : d.state === "expired" && d.recheck === "failing" ? "bad" : "muted"}>{d.state}</Badge>
        {d.recheck ? <> {recheckLabel[d.recheck] ?? d.recheck}</> : null}
        {requested ? <div role="status">{requested}</div> : null}
      </td>
      <td className="actions">
        {renewable ? (
          <ReasonAction
            label="Renew"
            title={`Renew the deployment exception for ${d.check_id}`}
            fieldLabel="Justification"
            description="A renewal needs a justification and a second approver (settings.approve); apply it once approved."
            submitLabel="Request renewal"
            onSubmit={async (justification) => {
              await send("POST", `${API}/deployment-exceptions/${d.exception_id}/renew`, { justification });
              setRequested("Renewal requested: it waits for a second approver.");
            }}
          />
        ) : null}
        <a href={auditHref(`deployment_exception:${d.exception_id}`)}>Audit history<span className="sr-only"> of this deployment exception</span></a>
      </td>
    </tr>
  );
}
