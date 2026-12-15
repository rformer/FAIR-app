package tests

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	posturev1 "github.com/rformer/fair-app/internal/api/posturev1"
	"github.com/rformer/fair-app/internal/approvals"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/settings"
)

// F-015 T-36: the STRIDE suite (design §8). Every threat in the §8 table
// is covered by named tests: those below, written as attacks, and earlier
// tests that already attack the same mitigation. TestSTRIDECatalog keeps
// the table and the suite in step. `make test-stride` runs the suite.

// strideSuite maps each §8 row ("Threat | Example") to its tests, as
// "<package dir>:<test name>".
var strideSuite = map[string][]string{
	"Spoofing | Forged profile package": {
		"db/tests:TestPostureImportSigned", "internal/profilepkg:TestVerifyRelease", "internal/profilegen:TestPackagesSignedReleaseTamper",
	},
	"Tampering | DBA or attacker edits `setting_value` directly": {
		"db/tests:TestPostureNoDirectWrites", "db/tests:TestPostureDirectEditDetected", "db/tests:TestDriftDetectsDirectDBEdit",
	},
	"Tampering | Exception expiry extended by editing the DB": {
		"db/tests:TestPostureNoDirectWrites", "db/tests:TestSTRIDEExceptionExtension", "db/tests:TestDriftExceptionExpiryAgainstTrail",
	},
	`Repudiation | "I didn't approve that loosening"`: {
		"db/tests:TestApprovalLifecycle", "db/tests:TestSTRIDERepudiationAndCollusion", "db/tests:TestAuditApprovalEvidencePosture",
	},
	"Information disclosure | Scanner reads Secrets": {
		"internal/scanner:TestScannerRBACIsReadOnlyAndMatchesAccess", "internal/scanner:TestPermissionManifest",
	},
	"Information disclosure | Posture page reveals restricted-BU overrides": {
		"db/tests:TestPostureAPIRestrictedBUHidden",
	},
	"Denial of service | Revert job starved or blocked": {
		"db/tests:TestRevertFaultInjection", "db/tests:TestDriftExceptionsAndMissedRevert", "db/tests:TestSTRIDERevertStarvation",
	},
	"Elevation of privilege | Collusion between two admins to loosen": {
		"db/tests:TestSecOpsSaaSNotifiesWeakening", "db/tests:TestExceptionDuration", "db/tests:TestRevertOnExpiry",
		"db/tests:TestSTRIDERepudiationAndCollusion",
	},
	"Elevation of privilege | Scanner ServiceAccount compromised": {
		"internal/scanner:TestScannerRBACIsReadOnlyAndMatchesAccess", "internal/scanner:TestScannerPodHardenedAndEgressRestricted",
		"db/tests:TestScannerChannelAuthentication", "db/tests:TestSTRIDECompromisedScanner",
	},
}

// strideF001 maps each F-001 design §7 row to its tests (F-001 T-40): the
// TestSTRIDEF001* attacks in stride_f001_test.go and earlier tests that
// attack the same mitigation.
// strideF002 maps F-002 design §8 (T-21) to the tests that attack each
// mitigation.
// strideF004 maps F-004's design §8 threats (T-16) to their tests.
var strideF004 = map[string][]string{
	"S: an estimator answers as another person | Answers only through definer functions taking the caller from the signed context; addressee and permission checked per call": {
		"db/tests:TestSTRIDEF004AnswerAuthor", "db/tests:TestEstimateInbox",
	},
	"T: an answer is changed after it was used | Revisions append-only for every role; provenance copied into the scenario version under its digest and re-checked by the database": {
		"db/tests:TestSTRIDEF004AnswerTamper", "db/tests:TestEstimateSchema", "db/tests:TestEstimateAcceptance",
	},
	"T: a client supplies a pooled result | The service computes combinations; the database re-computes them from the referenced revisions and refuses a mismatch": {
		"db/tests:TestSTRIDEF004CombinationChecked", "db/tests:TestEstimateAcceptance",
	},
	"R: an acceptance cannot be attributed | Audited in its transaction; provenance names the request, method and answers": {
		"db/tests:TestEstimateAuditEvents",
	},
	"I: an estimator is anchored by other answers or the scenario | Estimators read only their own answers and the snapshot; no scenario permissions in the Estimator role; drafts hidden": {
		"db/tests:TestSTRIDEF004Independence", "db/tests:TestEstimateInbox",
	},
	"I: a removed estimator, or one without the permission at the BU, keeps reading | Addressee and `estimate.submit` at the BU checked on every call": {
		"db/tests:TestSTRIDEF004EstimatorScope",
	},
	"I: question answers reach a person taking an exercise | No table privileges; functions return truths only after submission": {
		"db/tests:TestSTRIDEF004QuestionSecrecy", "db/tests:TestQuestionSets",
	},
	"I: calibration records are exposed | Visibility rules in the functions; views of others' records audited; retention": {
		"db/tests:TestSTRIDEF004CalibrationPrivacy", "db/tests:TestCalibration",
	},
	"D: request, answer or exercise floods | Limits (§4.4), body limits, settings bounds": {
		"db/tests:TestEstimateLimits", "db/tests:TestEstimateSchema",
	},
	"E: an estimator edits the scenario or accepts answers | Acceptance needs `estimate.request` and `scenario.edit`; the Estimator role holds neither": {
		"db/tests:TestSTRIDEF004Escalation",
	},
}

// strideF003 maps F-003's design §8 threats (T-15) to their tests.
var strideF003 = map[string][]string{
	"S: an analyst saves under another identity | Author from the signed DB context (ADR-007), never the body": {
		"db/tests:TestSTRIDEF003Author", "db/tests:TestRiskVersions",
	},
	"T: a version is edited in the database | Append-only triggers; digest re-checked; the trail records each version's digest": {
		"db/tests:TestSTRIDEF003VersionTamper", "db/tests:TestRiskAppendOnly", "db/tests:TestRiskBundle",
	},
	"T: an invalid document bypasses the service | Triggers re-check every invariant; parity test": {
		"db/tests:TestRiskValidationParity",
	},
	"T: a pin points at an entry the analyst cannot see | Pin visibility checked by trigger at write": {
		"db/tests:TestSTRIDEF003PinVisibility", "db/tests:TestRiskPins",
	},
	"R: a change cannot be attributed | Every change audited in its transaction with BU and change note": {
		"db/tests:TestRiskAuditEvents", "db/tests:TestRiskScenariosAPI",
	},
	"I: a child BU reads a sibling's or a restricted BU's library | Inherited read only up the caller's own ancestors, stopping at restricted BUs; RLS harness fixtures": {
		"db/tests:TestSTRIDEF003InheritedRead", "db/tests:TestInheritedRead", "db/tests:TestRLSHarnessEveryBUOwnedTable", "db/tests:TestRLSHarnessDetectsBrokenSharedTables",
	},
	"I: a move leaks a restricted scenario | Move refused out of a restricted subtree": {
		"db/tests:TestSTRIDEF003RestrictedMove", "db/tests:TestRiskMoveAndArchive",
	},
	"I: an export leaks unseen data | Export built under the requester's RLS context": {
		"db/tests:TestSTRIDEF003ExportScope", "db/tests:TestRiskExportImport",
	},
	"I: secrets pasted into free text | `looks_secret` in Go and the database": {
		"db/tests:TestRiskSecretsRefused",
	},
	"D: huge documents or imports | Text limits, document size limit (1 MiB), import size limit (4 MiB, the mutation body limit; T-11), API body limits": {
		"db/tests:TestRiskLimits",
	},
	"E: a reader without `library.edit` changes the library | Writes use the ordinary own-scope policy; inherited read is `SELECT` only": {
		"db/tests:TestSTRIDEF003InheritedWrite", "db/tests:TestInheritedRead",
	},
}

var strideF002 = map[string][]string{
	"Spoofing | A service submits events as another producer": {
		"db/tests:TestSTRIDEF002ProducerSpoofing", "db/tests:TestAuditSubmit", "db/tests:TestAuditSequenceAppendRefusesForgeries",
	},
	"Tampering | A DBA edits or deletes a record": {
		"db/tests:TestAuditAppendOnly", "db/tests:TestAuditSchemaAccess", "db/tests:TestAuditVerificationFindsTampering",
		"internal/audit/integrity:TestTamperingIsDetected",
	},
	"Tampering | Truncating the tail and re-signing": {
		"db/tests:TestAuditCheckpointCloseRefusesForgeries", "db/tests:TestAuditCheckpointWORMCopies", "db/tests:TestAuditVerificationCopiesAndArchives",
		"db/tests:TestAuditForwardSyslog", "internal/audit/evidence:TestCompare",
	},
	"Tampering, repudiation | Using a restore to hide deleted records": {
		"db/tests:TestSTRIDEF014RestoreGap", "db/tests:TestRestoreGapUndeclared", "db/tests:TestRestoreGapWORMCopies",
		"internal/audit/integrity:TestUndeclaredOrMismatchedGapFails",
	},
	"Tampering | Swapping an archive object": {
		"db/tests:TestAuditArchive", "db/tests:TestAuditArchiveS3", "db/tests:TestAuditVerificationCopiesAndArchives",
		"internal/audit/evidence:TestArchiveTamperCorpus",
	},
	`Repudiation | "I never exported that"`: {
		"db/tests:TestAuditExportBundle", "db/tests:TestAuditReadsAreRecorded", "db/tests:TestAuditHoldAPI",
	},
	"Information disclosure | An auditor reads restricted-BU before and after values": {
		"db/tests:TestAuditReadVisibility", "db/tests:TestAuditExportScope", "pkg/audit:TestNoSecretsInEvents",
	},
	"Information disclosure | Display names leak through the audit API": {
		"db/tests:TestSTRIDEF002NameLeak", "db/tests:TestAuditReadVisibility",
	},
	"Denial of service | Event flood, or audit service down": {
		"db/tests:TestSTRIDEF002ServiceDown", "db/tests:TestAuditIntakeWaitsForTheSequencer", "db/tests:TestAuditCapacity",
		"db/tests:TestAuditForwardBacklogAlert",
	},
	"Elevation of privilege | Using `audit.hold` to keep records forever": {
		"db/tests:TestSTRIDEF002HoldPrivilege", "db/tests:TestAuditHoldAPI", "db/tests:TestAccessReviews",
	},
}

var strideF001 = map[string][]string{
	"Spoofing | Forged or replayed SAML assertion; XML signature wrapping": {
		"internal/authn/saml:TestNegativeCorpus", "internal/authn/saml:TestNameIDCommentInjection", "internal/authn/saml:TestReplayAndRequestSingleUse",
		"db/tests:TestSAMLLoginEndToEnd", "internal/authn:TestTicket", "db/tests:TestLoginTicketRedemption",
	},
	"Spoofing | Session theft": {
		"db/tests:TestGatewaySessionCookieAndStorage", "db/tests:TestGatewayTimeouts", "db/tests:TestGatewayRevocation", "db/tests:TestGatewayCSRF",
		"db/tests:TestNetworkBindingModes", "db/tests:TestNetworkBindingStrictBU",
	},
	"Spoofing | Forged internal or proxy headers": {
		"db/tests:TestSTRIDEF001HeaderSpoofing", "db/tests:TestGatewayProxy", "db/tests:TestNetworkBindingClientAddressAndASN", "db/tests:TestServiceAccountMTLS",
	},
	"Tampering | App bug widens data scope": {
		"db/tests:TestDBContextScopesRows", "db/tests:TestDBContextFailsClosed", "db/tests:TestRLSHarnessEveryBUOwnedTable",
		"db/tests:TestRLSHarnessDetectsBrokenTables", "db/tests:TestAppRoleCannotBypassRLS", "db/tests:TestGrantSnapshotNeedsValidContext",
		"db/tests:TestScopeForms", "db/tests:TestNewestQuery",
	},
	"Tampering | Admin edits a role to gain access": {
		"db/tests:TestAssignmentEscalationSuite", "db/tests:TestCustomRoleAccess", "db/tests:TestCustomRoleLifecycle",
		"db/tests:TestSoDBlocksCustomRolesUnlessExcepted", "db/tests:TestAccessReviews",
	},
	"Repudiation | Admin denies a change": {
		"pkg/audit:TestCatalogMatchesCode", "internal/iamapi:TestOpenAPIMatchesRoutes", "db/tests:TestApprovalSecondAdmin", "db/tests:TestApprovalLifecycle",
	},
	"Information disclosure | ID enumeration across BUs": {
		"db/tests:TestSTRIDEF001Enumeration", "db/tests:TestIDPRoutingByDomain", "db/tests:TestSCIMListing", "db/tests:TestUserAdminVisibility",
	},
	"Information disclosure | Restricted BU leaks via roll-ups": {
		"db/tests:TestRollupLeakage", "db/tests:TestRestrictedBUAdministration", "db/tests:TestEntitlementReport",
	},
	"Denial of service | Login floods; SCIM bulk abuse": {
		"internal/authn:TestDiscoveryRateLimit", "internal/scim:TestRateLimitPerToken", "db/tests:TestSCIMBulk", "db/tests:TestBreakglass",
		"db/tests:TestSTRIDEF001RateLimits",
	},
	"Elevation of privilege | BU Admin grants admin rights or crosses a restricted boundary": {
		"db/tests:TestAssignmentEscalationSuite", "db/tests:TestAssignmentScope", "db/tests:TestRestrictedBUAdministration",
		"db/tests:TestGroupMappingConflictsAndAuthority", "db/tests:TestSTRIDEF001ServiceAccountEscalation",
	},
	"Elevation of privilege | Break-glass misuse": {
		"db/tests:TestBreakglass", "db/tests:TestIdPOutageRecoveryDrill",
	},
}

// strideF005 maps F-005's design §8 threats (T-16) to their tests.
var strideF005 = map[string][]string{
	"S: a client poses as the engine, or calls the engine directly | The gate pins client certificates; the engine listens only on its pod's Unix socket; NetworkPolicy admits only the risk service": {
		"internal/enginegate:TestSTRIDEF005EngineChannel", "internal/enginegate:TestRefusals", "internal/enginegate:TestEngineManifest",
	},
	"T: stored results are altered | Finished runs, results and series append-only for every role; results digest recorded and in the audit event; reproduce re-derives it": {
		"db/tests:TestSTRIDEF005ResultTamper", "db/tests:TestAnalysisSchema", "db/tests:TestAnalysisReproduce",
	},
	"T: a client supplies results or forges a run's record | Results are written only by `finish_run`, once, for a running run; the record's engine fields come from `Info`, not the request": {
		"db/tests:TestSTRIDEF005ResultWrite", "db/tests:TestAnalysisRunFailures",
	},
	"T: a faulty or substituted engine produces wrong numbers | Validation in CI and at image build, startup self-check, refusal of unvalidated engines; image digest from the signed release manifest recorded on every run": {
		"db/tests:TestSTRIDEF005EngineValidation", "internal/releasemanifest:TestEngineCheck",
	},
	"R: a run or aggregate cannot be attributed | Audited in its transaction with actor, BU and bundle digest": {
		"db/tests:TestAnalysisAuditEvents",
	},
	"I: results cross business units | RLS (`analysis`) on every table; aggregates visible only with every member": {
		"db/tests:TestSTRIDEF005Visibility", "db/tests:TestRLSHarnessEveryBUOwnedTable", "db/tests:TestAnalysisAggregates",
	},
	"I: the engine sees or keeps more than needed | It receives the bundle only, holds no database credentials, keeps nothing after a run, has no egress": {
		"internal/enginegate:TestSTRIDEF005EngineIsolation", "internal/enginegate:TestEngineManifest",
	},
	"D: run floods or huge runs | Per-requester active-run limit, iteration and size bounds, member limits, chunked engine memory, the River queue": {
		"db/tests:TestAnalysisLimits", "db/tests:TestAnalysisRunLimits",
	},
	"E: a viewer runs or cancels simulations | `analysis.run` required; viewers hold only `analysis.view`": {
		"db/tests:TestSTRIDEF005Escalation", "db/tests:TestAnalysisRunsAPI",
	},
}

// strideF006 maps F-006's design §7 threats (T-08) to their tests. A
// reference into web/ names a node --test file and a test's title (the
// chart modules' unit tests, run by make test-stride with Node).
var strideF006 = map[string][]string{
	"I: a comparison or histogram shows results of a BU the user cannot see | Every route reads under RLS with the caller's context; aggregates need every member visible (F-005); comparisons are all or nothing": {
		"db/tests:TestSTRIDEF006Visibility", "db/tests:TestAnalysisHistogram", "db/tests:TestAnalysisCompare",
	},
	"I: a comparison reveals that a hidden result exists, or which item is hidden | One 404 body for unseen and nonexistent items, whichever position; 409 only for items the caller sees": {
		"db/tests:TestSTRIDEF006ComparisonOracle", "db/tests:TestAnalysisCompare",
	},
	"T/E: a downloaded CSV runs formulas in the user's spreadsheet (CSV injection) | Text cells neutralized; numbers written only from floats": {
		"internal/analysis:TestAnalysisCSVNeutralized", "db/tests:TestAnalysisCSV",
	},
	"T/E: a downloaded SVG carries script from a user-chosen name | Names reach the SVG only as React text; serialized SVG is checked to have no `script`, `foreignObject`, event attributes or external references": {
		"web/src/charts/export.test.ts:anything that acts or loads is refused", "web/src/charts/export.test.ts:a plain drawing passes, escaped markup in text included",
	},
	"R: data leaves the platform unattributed | CSV routes and image downloads record `analysis.downloaded` with actor, BU, subject, view, format and download id, in the transaction; fail closed": {
		"db/tests:TestAnalysisDownloadEvents", "db/tests:TestSTRIDEF006Visibility",
	},
	"D: costly requests (histograms of large series, six-way comparisons) | Series size bounded by F-005 (≤ 20,000,000 values per run); comparisons ≤ 6 items; one series read per histogram; the benchmark gate holds the budgets": {
		"db/tests:TestAnalysisResultViewLimits", "db/tests:TestAnalysisLimits",
	},
	"E: a viewer changes results | Every F-006 route is a read, apart from recording downloads; results stay append-only (F-005)": {
		"db/tests:TestSTRIDEF006ReadOnly", "db/tests:TestSTRIDEF005ResultTamper",
	},
}

// strideF007 maps F-007's design §7 threats (T-11) to their tests.
var strideF007 = map[string][]string{
	"I: a risk, its treatment or a roll-up crosses business units | RLS on every table (`register`, `treatment`); roll-ups include only visible risks with visible pins; nested aggregates visible only with every leaf": {
		"db/tests:TestSTRIDEF007Visibility", "db/tests:TestRegisterRisksAPI", "db/tests:TestRLSHarnessEveryBUOwnedTable",
	},
	"I: a roll-up reveals a restricted subtree's detail | Aggregate-only units contribute one mean total through `rollup_definer`; their risks, scenarios and series never enter the aggregate": {
		"db/tests:TestSTRIDEF007RestrictedRollup", "db/tests:TestRegisterRollups",
	},
	"I: treatment details reach people without treatment.view | Treatment is its own RLS resource type; the risk's API omits it without the permission": {
		"db/tests:TestSTRIDEF007TreatmentScope", "db/tests:TestRegisterTreatment",
	},
	"T: a risk's history is altered | Versions append-only for every role; heads and links changed only by definer functions and triggers": {
		"db/tests:TestSTRIDEF007HistoryTamper", "db/tests:TestRegisterSchema",
	},
	"T: loss counted twice, or a pin that does not stand for the scenario | One open risk per scenario (unique index); pins checked in the database (scenario, state, iterations, control set)": {
		"db/tests:TestSTRIDEF007Pins", "db/tests:TestRegisterValidationParity",
	},
	"R: a change cannot be attributed | Every change audited in its transaction with actor, BU and reason": {
		"db/tests:TestRegisterAuditEvents",
	},
	"D: roll-up floods | One running roll-up per BU and requester, one request per BU per minute, 2,000 risks, 200 members per node, node reuse": {
		"db/tests:TestRegisterRollupLimits", "db/tests:TestRegisterRollups",
	},
	"E: a viewer edits risks, or a risk owner gains engine use beyond the register | register.edit / treatment.edit required; exposure and roll-up aggregates only through register functions, of results the caller sees": {
		"db/tests:TestSTRIDEF007Escalation", "db/tests:TestRegisterExposure",
	},
}

// strideF008 maps F-008's design §7 threats (T-09) to their tests.
var strideF008 = map[string][]string{
	"E: someone accepts a risk beyond their authority | The tier's BU and approvals are fixed at request (or review) from the settings in force; the definer checks `acceptance.approve` at the tier's BU for each decision": {
		"db/tests:TestSTRIDEF008Authority", "db/tests:TestAcceptanceLifecycle",
	},
	"E: one person requests and approves, or approves twice | Requester, owner and approvers differ; one decision per approver; F-001's built-in SoD rule keeps `analysis.edit` and `acceptance.approve` apart": {
		"db/tests:TestSTRIDEF008SeparationOfDuties", "db/tests:TestSoDBlocksCustomRolesUnlessExcepted",
	},
	"T: an acceptance's history or evidence is altered | Heads written only by definer functions; steps append-only for every role; the evidence copied at request": {
		"db/tests:TestSTRIDEF008HistoryTamper", "db/tests:TestAcceptanceSchema",
	},
	"T: an acceptance outlives its terms | Expiry bounded by the setting; the job expires, and reads treat a past expiry as expired; a higher tier suspends": {
		"db/tests:TestAcceptanceSweep", "db/tests:TestAcceptanceAPI",
	},
	"I: acceptances cross business units | RLS on both tables (`acceptance`); the inbox lists only acceptances the caller can see and decide": {
		"db/tests:TestSTRIDEF008Visibility", "db/tests:TestRLSHarnessEveryBUOwnedTable",
	},
	"I: an acceptance inside a restricted subtree is decided from outside it | A tier's BU never leaves the risk's restricted subtree (§3.4, amended)": {
		"db/tests:TestAcceptanceRestrictedTier",
	},
	"R: a decision cannot be attributed | Every step audited in its transaction with actor, BU and reason": {
		"db/tests:TestSTRIDEF008Attribution", "db/tests:TestAcceptanceSweep",
	},
	"D: request floods | One open request per risk; bodies bounded; the job's sweep set-based": {
		"db/tests:TestSTRIDEF008Limits", "db/tests:TestAcceptanceSweep",
	},
}

// F-009 T-15: design §7.
var strideF009 = map[string][]string{
	"I: notices leak risk data to email and chat tools | Fixed templates over a minimal envelope; titles only by setting and never for restricted units; webhooks scoped to a BU subtree and restricted units only by their own webhooks": {
		"db/tests:TestSTRIDEF009Content", "internal/notify:TestMinimalContent", "db/tests:TestNotifyFanOut",
	},
	"I: a notice reaches someone who lost access | Recipients re-checked at fan-out and before each email: active, permission, item visibility": {
		"db/tests:TestSTRIDEF009Recheck", "db/tests:TestNotifyFanOut",
	},
	"I, E: a channel used to reach internal systems (SSRF) | Allow-listed hosts; resolved addresses checked, internal ranges always refused, private only when air-gapped; the checked address dialled; no redirects or proxies": {
		"db/tests:TestSTRIDEF009Destinations", "internal/egress:TestCheckAddr", "internal/egress:TestResolve", "internal/egress:TestDialChecksAndPins", "internal/egress:TestHTTPClient",
	},
	"S, T: a forged or replayed webhook delivery | HMAC-SHA-256 over id, timestamp and body with a per-webhook secret; delivery ids stable across retries": {
		"db/tests:TestSTRIDEF009Signing", "internal/notify:TestSTRIDEF009Signing", "internal/notify:TestSignStandardWebhooks", "internal/notify:TestWebhookSender",
	},
	"I: secrets and credentials disclosed | Webhook secrets shown once, kept as ciphertext under a key file; SMTP passwords are files, never accepted by the API; TLS 1.2 floor with verified certificates": {
		"db/tests:TestSTRIDEF009Secrets", "internal/notify:TestSTRIDEF009TLSFloor", "internal/notify:TestKeyring", "internal/notify:TestSMTPSender",
	},
	"T: injection through notice content | Template escaping, header encoding, CR/LF refused, links built from the base URL": {
		"db/tests:TestSTRIDEF009Injection", "internal/notify:TestInjection",
	},
	"E: users read others' notices or change channels | Own rows only, by the signed context; channels need notification.manage (privileged)": {
		"db/tests:TestSTRIDEF009Access", "db/tests:TestNotifyAPI",
	},
	"R: configuration changes or failures not attributable | Channel changes, tests, failures, refusals and preference changes audited in their transactions": {
		"db/tests:TestNotifyAuditEvents", "db/tests:TestNotifyChannels",
	},
	"D: a slow or failing channel blocks delivery, or notices flood | Per-delivery claims with SKIP LOCKED; back-off per delivery; timeouts and capped responses; batches; recipient cap": {
		"db/tests:TestNotifyDelivery", "db/tests:TestNotifyFanOut",
	},
}

// strideF010 maps F-010's design §7 rows (T-19).
var strideF010 = map[string][]string{
	"I: a report or the dashboard shows data its requester cannot see | Reads under the requester's own context and existing RLS (request context, or the delegated context bound to their run); restricted BUs by roll-up mode; calibration tables never read": {
		"db/tests:TestSTRIDEF010Visibility", "db/tests:TestReportDashboard", "db/tests:TestReportReaders", "internal/reports:TestReadersReadNoCalibration",
	},
	"E, S: the delegated context is used to write, for another user, or outside a run | Purpose-`report` keys held only by the risk service; honoured only in read-only transactions, for the run's requester, with the run's nonce while it is running; scope version checked": {
		"db/tests:TestSTRIDEF010DelegatedContext", "db/tests:TestReportDelegatedContext",
	},
	"I: report files reach someone else | Runs and files listed and served to their requester only, permission re-checked at download; files in a private store; notices carry links only": {
		"db/tests:TestSTRIDEF010Files", "db/tests:TestReportRuns", "db/tests:TestReportSchedules",
	},
	"I: trends leak restricted or hidden data | Snapshot rows under RLS; roll-up rows only to viewers who see every included risk and have the aggregate-only coverage": {
		"db/tests:TestSTRIDEF010Trends", "db/tests:TestReportTrend",
	},
	"T: injection through report content | Values only as text in PDF strings and structure; CSV formula cells neutralized; canonical JSON; fixed file names; no external resources in PDFs": {
		"db/tests:TestSTRIDEF010Injection", "internal/reports/doc:TestCSV", "internal/reports/doc:TestJSON", "internal/report:TestDocUnicodeAndRules",
	},
	"T: a report file altered after it left | SHA-256 per file in the listing and in `report.generated`": {
		"db/tests:TestSTRIDEF010Digests",
	},
	"R: data taken out cannot be attributed | Requests (with reasons), generation, failures, downloads and schedule changes recorded in their transactions; a download fails if its event cannot be": {
		"db/tests:TestReportAuditEvents",
	},
	"D: huge or many reports exhaust the service | Scope, size, running and schedule limits checked before work; a River queue with bounded workers; schedules catch up once": {
		"db/tests:TestSTRIDEF010Limits", "db/tests:TestBenchmarkGateReports", "db/tests:TestReportRuns", "db/tests:TestReportSchedules",
	},
}

// strideF011 maps F-011's design §7 rows (T-20).
var strideF011 = map[string][]string{
	"E: an integration writes outside its scope or kind | BU subtree and kind checked per record in the database; restricted subtrees only by managers inside; accepted changes run under the reviewer's RLS; connectors push as a scoped service account": {
		"db/tests:TestSTRIDEF011Scope", "db/tests:TestImportBatches", "db/tests:TestIntegrations",
	},
	"T, E: imported data changes an analysis silently | Everything but descriptive fields is a proposal; pins never move; accept checks expected_version; derived reference classes are proposals": {
		"db/tests:TestSTRIDEF011Proposals", "db/tests:TestProposals", "db/tests:TestProposalReview", "db/tests:TestLossEventsAndDerivations",
	},
	"I, E: a connector is used to reach internal systems (SSRF) | Allow-list with dual approval; F-009's guard (internal ranges refused, private only air-gapped, the checked address dialled, no redirects or proxies); paging URLs re-checked; egress only from the integrate pod": {
		"db/tests:TestSTRIDEF011Destinations", "db/tests:TestIntegrationsAPI", "db/tests:TestConnectorRunner", "internal/egress:TestCheckAddr", "internal/egress:TestResolve", "internal/egress:TestDialChecksAndPins", "internal/egress:TestHTTPClient", "internal/integration:TestConnectorRefusals",
	},
	"I: credentials disclosed | Sealed under a key file, accepted once, never returned or logged; decrypted only by the runner": {
		"db/tests:TestSTRIDEF011Secrets", "db/tests:TestIntegrationsAPI", "internal/integration:TestKeyring",
	},
	"T: injection through imported values | Typed validation per kind; text only as data; CSV formula prefixes neutralized when exported (F-010); canonical JSON; no expression mappings": {
		"db/tests:TestSTRIDEF011Injection", "internal/integration:TestParseJSONRefusesBatches", "internal/integration:TestValidateKinds",
	},
	"I: loss events or proposals leak across BUs | Loss events under RLS (library); proposals listed by the target's view scope; derivations within one restricted root": {
		"db/tests:TestSTRIDEF011Visibility", "db/tests:TestLossEventsAndDerivations",
	},
	"S: a forged batch or a replayed upload | Batches need a token for a principal holding `integration.push` or `manage`; Idempotency-Key; staged digests; external IDs scoped to their integration": {
		"db/tests:TestSTRIDEF011Batches", "db/tests:TestImportBatches",
	},
	"R: changes not attributable | Integration, credential, run, refusal and decision events in their transactions; provenance per version": {
		"db/tests:TestIntegrationAuditEvents", "db/tests:TestIntegrationsAPI",
	},
	"D: huge or frequent batches exhaust the service | Size, record, run-rate and integration limits before work; bounded pages and timeouts; one run per integration at a time": {
		"db/tests:TestSTRIDEF011Limits", "db/tests:TestBenchmarkGateImports", "db/tests:TestImportBatches",
	},
}

// strideF013 maps F-013's design §7 rows (T-12).
var strideF013 = map[string][]string{
	"T: a malicious catalog or profile (XXE-like expansion, huge files, deep nesting, links) | JSON only, validated against the pinned OSCAL schema; size, count and depth limits; nothing fetched (no `href` followed, no back-matter resources read); whole-file refusal": {
		"db/tests:TestSTRIDEF013Imports", "internal/framework:TestParseCatalog", "internal/framework:TestParseProfile", "internal/framework:TestParseMappingCollection",
	},
	"T, E: frameworks changed by someone without `framework.manage`, or shipped content altered | Imports and retirements need `framework.manage` at the root (privileged); framework tables definer-only and immutable (PF033); shipped content embedded and digested in the signed release manifest": {
		"db/tests:TestSTRIDEF013Frameworks", "db/tests:TestFrameworkSchema", "db/tests:TestShippedFrameworks", "db/tests:TestFrameworkImports",
	},
	"I: coverage leaks controls of business units the viewer cannot see | The projection under RLS; restricted units only by roll-up mode, as counts; derived coverage only from visible controls": {
		"db/tests:TestSTRIDEF013Coverage", "db/tests:TestFrameworkCoverage", "db/tests:TestRLSHarnessEveryBUOwnedTable",
	},
	"T: coverage overstates compliance | Only full, direct mappings to controls in place count as in place; derived and partial shown apart; no score": {
		"db/tests:TestFrameworkCoverage",
	},
	"E: a mapping or proposal changes an analysis | Mappings live in control versions (scenarios keep their pins); proposed scenarios are not saved; nothing runs by itself": {
		"db/tests:TestSTRIDEF013Proposals", "db/tests:TestRequirementScenarios",
	},
	"T: injection through framework text | Text stored and shown as data; CSV exports neutralized (F-010); statements rendered as text, never HTML": {
		"db/tests:TestSTRIDEF013Injection", "internal/analysis:TestAnalysisCSVNeutralized",
	},
	"R: changes not attributable | Imports with file digests, retirements, mapping changes and exports recorded in their transactions": {
		"db/tests:TestFrameworkAuditEvents", "db/tests:TestControlMappings",
	},
	"D: large imports or coverage reads exhaust the service | Limits before work; imports as bounded jobs; coverage set-based with the scope read once (F-010 T-18)": {
		"db/tests:TestSTRIDEF013Limits", "db/tests:TestBenchmarkGateFrameworks",
	},
}

// strideF012 maps F-012's design §6 rows (T-19).
var strideF012 = map[string][]string{
	"T: a tampered dependency or action enters a build | Everything pinned by digest or hash; Dependabot updates reviewed; vulnerability gates": {
		"internal/pincheck:TestPinsEnforced", "internal/pincheck:TestRepositoryPinned",
	},
	"S, T: a forged or swapped image runs in SaaS | KMS and keyless signatures, SLSA L3 provenance, admission refuses unsigned or mismatched images": {
		"internal/platformstride:TestSTRIDEF012Admission", "internal/fleet:TestAdmissionPolicy",
	},
	"T: an image differs from the source it claims | Reproducible builds checked on every release; provenance names the source commit": {
		"internal/platformstride:TestProvenanceNamesSource", "internal/platformstride:TestSTRIDEF012Reproducible",
	},
	"E: the release key is misused | Key in a FIPS HSM (KMS), sign-only role, callable only by the release workflow on a `v*` tag (OIDC conditions); key use logged in CloudTrail": {
		"internal/platformstride:TestSTRIDEF012ReleaseKey", "internal/kmssign:TestRefusesOtherKeys", "internal/kmssign:TestFailsClosed",
	},
	"I: telemetry or logs leak risk data or secrets | Attribute allow-list; no paths' ids, queries, bodies or arguments; redaction test": {
		"db/tests:TestTelemetryRedaction", "pkg/telemetry:TestFilteredDropsEventsAndStatusText", "pkg/telemetry:TestHTTPRoutePatternOnly",
	},
	"I: one customer's instance reaches another's data | Account per instance, no peering, per-instance keys, SCPs": {
		"internal/platformstride:TestSTRIDEF012InstanceIsolation",
	},
	"E: operators hold standing access to customer data | Just-in-time, second approval, time-bound, no data-plane rights; data only by customer-consented break-glass": {
		"internal/platformstride:TestSTRIDEF012OperatorAccess", "internal/accessctl:TestExpireRemovesWhatNoActiveRequestBacks", "internal/accessctl:TestGrantRefusesOutsideTheWindow", "internal/accessctl:TestOperatorRBACReachesNoData",
	},
	"T, R: unreviewed or unattributed production changes | Branch protection as code, GitOps only, evidence export pairs every deployment with an approved PR": {
		"internal/platformstride:TestSTRIDEF012BranchProtection", "internal/changeevidence:TestCollect", "internal/cicheck:TestRequiredChecksCoverJobs",
	},
	"T: infrastructure drifts from code | Daily drift plans alert; applies only from approved plans": {
		"internal/platformstride:TestSTRIDEF012Drift", "internal/infraplan:TestDryRun",
	},
	"D: a bad release spreads across the fleet | Rings, soak times, health gates, stop on failure, rollback compatibility": {
		"internal/fleetctl:TestPromoteStops", "internal/fleetctl:TestRollback", "db/tests:TestUpgradeFromPreviousReleases",
	},
}

// strideF014 maps F-014's design §7 rows (T-35).
var strideF014 = map[string][]string{
	"S, T: a tampered, substituted or foreign-key-signed release, chart or package is installed | `fairctl` verifies the manifest, `SHA256SUMS`, `package-manifest.json`, every image's signature and attestations offline with the release key before acting; images by digest; the gate refuses a chart or package that differs from the manifest": {
		"internal/releaseverify:TestSTRIDEF014Verify", "internal/releaseverify:TestVerifyMatchesVerifyRelease",
	},
	"T: chart values or a bare `helm install` weaken the reference hardening | Templates are the reference render; closed values schema with no security fields; every option combination checked in the gate; in-cluster preflight hook": {
		"internal/fleet:TestSTRIDEF014ChartValues", "internal/chartgate:TestChartOptionsPassChecks", "internal/fleet:TestChartMatchesFleet",
	},
	"E: preflight accepts what drift would report, or the reverse | One check implementation over the same objects (overlay reader); parity over every distribution fixture": {
		"internal/preflight:TestPreflightMatchesDrift",
	},
	"E: an override hides an insecure deployment | Hard floor without override, none in SaaS; overrides named, reasoned, high severity, expiring deployment exceptions in the POA&M; re-checked at expiry; upgrade refuses an expired failing one": {
		"db/tests:TestSTRIDEF014Overrides",
	},
	"I: generated credentials leak through output, values, Helm records, ConfigMaps, reports or logs | FIPS random source; delivered only to the key store; decisions refuse secrets; SCRAM verifiers to the database; scans after install": {
		"internal/credentials:TestSTRIDEF014NoSecrets", "internal/installer:TestDecisionsRefuseSecrets",
	},
	"S, E: a forged, altered or other installation's licence is accepted, or the licence disables a control | Dedicated KMS licence key; offline verification with embedded keys; installation and mode binding; the gate's list proven free of security routes; the licence never touches settings": {
		"internal/license:TestSTRIDEF014License", "internal/server:TestLicenseNeverGatesSecurity",
	},
	"D: a lapsed licence stops governance or holds data | The limited state refuses only OQ9's creations; sign-in, reads, exports, audit, posture, acceptances, notifications and backups continue; nothing deleted or hidden": {
		"db/tests:TestLicenseLimitedState",
	},
	"T, D: an upgrade from an unsupported release, a downgrade or a failed migration loses data | Window and downgrade refused; verified backup within 24 hours; expand–contract; rollback to the previous images": {
		"internal/upgrade:TestSTRIDEF014Upgrade", "db/tests:TestUpgradeFromPreviousReleases",
	},
	"I: backups expose data or keys | AES-256-GCM under the customer's backup key; keys only in the separately encrypted key snapshot, never beside the data; destinations without credentials in records": {
		"internal/backup:TestSTRIDEF014BackupConfidentiality",
	},
	"T: an altered backup is restored, or a restore shortens retention or releases holds | Manifest signature and chunk digests before use; retain-until and holds re-applied, never shorter; installation closed until AC-38's checks pass": {
		"db/tests:TestSTRIDEF014Restore",
	},
	"R, T: a restore is used to disguise deleting audit records | A gap is accepted only with a gap row whose external checkpoint copies verify and chain from the restored head; numbers never reused; any other gap fails": {
		"db/tests:TestSTRIDEF014RestoreGap",
	},
	"T, R: uninstall or decommissioning destroys retained evidence | Uninstall keeps data; destruction a separate, confirmed step naming the installation; refused within retention or under hold; keys last, public keys kept; signed record": {
		"internal/decommission:TestSTRIDEF014Decommission",
	},
	"E: the installer or its hooks leave cluster-wide rights behind | Hook RBAC read-only and deleted with the hook; the running platform holds no cluster-wide write rights; the operator's writes confined to `fair-data`; RBAC hashed in the manifest": {
		"internal/chartgate:TestSTRIDEF014ClusterRights",
	},
	"I: an air-gapped installation reaches outside | Everything in the package; `no_egress` preflight; CI installs, upgrades and restores with no egress; nothing calls the vendor": {
		"cmd/fairctl:TestSTRIDEF014NoEgress",
	},
}

// The threat tables and the suites agree: every row has tests, every test
// exists and is run by make test-stride, and no mapping names a row the
// design no longer has. Runs without a database.
func TestSTRIDECatalog(t *testing.T) {
	root := filepath.Join("..", "..")
	mk, err := os.ReadFile(filepath.Join(root, "Makefile")) // #nosec G304 -- the repository's own file
	if err != nil {
		t.Fatal(err)
	}
	// make test-stride runs the TestSTRIDE* tests and those its lists name.
	run := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^STRIDE_(?:DB|UNIT)_TESTS = (.*)$`).FindAllSubmatch(mk, -1) {
		for _, n := range strings.Split(strings.TrimSpace(string(m[1])), "|") {
			run[n] = true
		}
	}
	for _, c := range []struct {
		feature, section string
		min              int
		suite            map[string][]string
	}{
		{"F-015-security-posture-profiles", "## 8.", 9, strideSuite},
		{"F-001-identity-bu-rbac", "## 7.", 11, strideF001},
		{"F-002-audit-trail", "## 8.", 9, strideF002},
		{"F-003-fair-data-model", "## 8.", 11, strideF003},
		{"F-004-estimate-capture", "## 8.", 10, strideF004},
		{"F-005-simulation-engine", "## 8.", 9, strideF005},
		{"F-006-results-visualization", "## 7.", 7, strideF006},
		{"F-007-risk-register", "## 7.", 8, strideF007},
		{"F-008-risk-acceptance", "## 7.", 8, strideF008},
		{"F-009-notifications", "## 7.", 9, strideF009},
		{"F-010-reporting-export", "## 7.", 8, strideF010},
		{"F-011-integrations", "## 7.", 9, strideF011},
		{"F-013-control-frameworks", "## 7.", 8, strideF013},
		{"F-012-platform-engineering", "## 6.", 10, strideF012},
		{"F-014-distribution-installer", "## 7.", 14, strideF014},
	} {
		rows := threatRows(t, filepath.Join(root, "specs", "features", c.feature, "design.md"), c.section)
		if len(rows) < c.min {
			t.Fatalf("%s: found %d threat rows: %q", c.feature, len(rows), rows)
		}
		for _, r := range rows {
			if len(c.suite[r]) == 0 {
				t.Errorf("%s threat %q has no tests in the STRIDE suite", c.feature, r)
			}
		}
		for r, tests := range c.suite {
			if !slices.Contains(rows, r) {
				t.Errorf("%s: the suite maps %q, which is not a threat row", c.feature, r)
			}
			for _, ref := range tests {
				dir, name, _ := strings.Cut(ref, ":")
				if strings.HasPrefix(dir, "web/") {
					// A node --test file and a test's title (F-006 T-08).
					b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dir))) // #nosec G304 -- the repository's own test file
					if err != nil || !strings.Contains(string(b), "test(\""+name+"\"") {
						t.Errorf("%q: test %s not found", r, ref)
					}
					if !strings.Contains(string(mk), "cd web && node --test") {
						t.Errorf("%q: make test-stride does not run the web unit tests", r)
					}
					continue
				}
				if !run[name] && !strings.HasPrefix(name, "TestSTRIDE") && (dir != "db/tests" || !runsByPrefix(run, name)) {
					t.Errorf("%q: %s is not run by make test-stride", r, name)
				}
				if dir != "db/tests" && !strings.Contains(string(mk), " ./"+dir+"/") {
					t.Errorf("%q: make test-stride does not test ./%s/", r, dir)
				}
				files, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(dir), "*_test.go"))
				re := regexp.MustCompile(`(?m)^func ` + name + `\(t \*testing\.T\)`)
				found := false
				for _, file := range files {
					b, err := os.ReadFile(file) // #nosec G304 -- the repository's own test files
					if err == nil && re.Match(b) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%q: test %s not found", r, ref)
				}
			}
		}
	}
}

// runsByPrefix: the database tests run with -run '^(...)', so a listed name
// also runs the tests it prefixes.
func runsByPrefix(run map[string]bool, name string) bool {
	for n := range run {
		if strings.HasPrefix(name, n) {
			return true
		}
	}
	return false
}

// threatRows reads "Threat | Example" from the STRIDE table in a design's
// section.
func threatRows(t *testing.T, path, section string) []string {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- the repository's own file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var rows []string
	in := false
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, section):
			in = true
		case in && strings.HasPrefix(line, "## "):
			in = false
		case in && strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| Threat") && !strings.HasPrefix(line, "|---"):
			cells := strings.Split(strings.Trim(line, "| "), " | ")
			rows = append(rows, cells[0]+" | "+cells[1])
		}
	}
	return rows
}

// Tampering: an exception's expiry (or approver) edited in the database is
// detected by its row MAC as a critical finding; posture's own updates keep
// the MAC valid.
func TestSTRIDEExceptionExtension(t *testing.T) {
	e, ev, _, _ := evaluatorFixture(t)
	ctx := context.Background()
	mem := audit.NewMemory()
	d := posture.Drift{DB: e.posturePool(), Audit: mem}
	x := approvedException(t, e, ev, 30*24*time.Hour)
	subject := "exception:" + x.ID
	scan := func() posture.ScanResult {
		t.Helper()
		res, err := d.Scan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := scan(); len(res.Opened) != 0 {
		t.Fatalf("findings for an untouched exception: %v", ids(res.Opened))
	}

	// The attack: a superuser extends the expiry by ten years.
	e.admin(e.db, "UPDATE posture.exception SET expires_at = expires_at + interval '10 years' WHERE id = '"+x.ID+"'")
	res := scan()
	i := slices.IndexFunc(res.Opened, func(f posture.Finding) bool {
		return f.CheckID == posture.CheckRowMAC && f.Subject == subject
	})
	if i < 0 {
		t.Fatalf("the extended exception was not detected: %v", ids(res.Opened))
	}
	if f := res.Opened[i]; f.Severity != "critical" || !slices.Contains(f.Controls, "CM-5") || !strings.Contains(f.Remediation, "exception record") {
		t.Fatalf("finding %+v", f)
	}
	if ev := mem.OfType(posture.EventDriftDetected); len(ev) == 0 || ev[len(ev)-1].Severity != audit.SeverityCritical {
		t.Fatalf("not audited as critical: %+v", mem.Events())
	}

	// Rewriting the approver (to disown the approval) is detected the same way.
	other := e.adminQuery("SELECT id FROM iam.app_user WHERE email = 'auditor@example.test'")
	y := approvedException(t, e, ev, 0)
	e.admin(e.db, "UPDATE posture.exception SET approved_by = '"+other+"' WHERE id = '"+y.ID+"'")
	if !slices.Contains(ids(scan().Opened), posture.CheckRowMAC+" exception:"+y.ID) {
		t.Fatal("a rewritten approver was not detected")
	}

	// No laundering: posture's later updates (y superseded x; z supersedes
	// y and is then reverted) never re-sign a tampered row, while an
	// untouched exception stays valid through them.
	z := approvedException(t, e, ev, 0)
	expire(e, z.ID)
	if out, err := posture.RevertDue(ctx, e.posturePool(), audit.NewMemory(), nil); err != nil || len(out) != 1 || out[0].Err != nil {
		t.Fatalf("revert: %+v %v", out, err)
	}
	res = scan()
	if len(res.Opened)+len(res.Resolved) != 0 {
		t.Fatalf("after posture's own updates: opened %v, resolved %v", ids(res.Opened), ids(res.Resolved))
	}
	got := e.adminQuery("SELECT string_agg(key, ',' ORDER BY key) FROM posture.mac_mismatches() WHERE key LIKE 'exception:%'")
	want := []string{subject, "exception:" + y.ID}
	slices.Sort(want)
	if got != strings.Join(want, ",") {
		t.Fatalf("exception MAC mismatches %q, want %q", got, want)
	}
}

// Denial of service: a revert blocked by a row lock gives up within the lock
// timeout, is recorded as revert_failed and retried, and does not hold up
// the other reverts in the batch.
func TestSTRIDERevertStarvation(t *testing.T) {
	e, ev, _, _ := evaluatorFixture(t)
	ctx := context.Background()
	pool := e.posturePool()
	blocked := approvedException(t, e, ev, 0)
	expire(e, blocked.ID)
	// A second due exception on another setting.
	admin := e.adminQuery("SELECT id FROM iam.app_user WHERE email = 'admin@example.test'")
	free := e.adminQuery(`SET ROLE posture_definer; INSERT INTO posture.exception (key, value, bound_at_creation, justification, owner_id,
		approved_by, created_at, expires_at, state) VALUES ('session.idle_timeout', '"30m0s"', '"15m0s"', 'pilot', '` + admin + `', '` + admin + `',
		now() - interval '30 days', now() - interval '1 second', 'active') RETURNING id`)
	e.admin(e.db, `SET ROLE posture_definer; SELECT posture.write_value('session.idle_timeout', NULL, '"30m0s"', 'exception', NULL, '`+free+`')`)

	// Another session holds the blocked setting's row.
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	holder := exec.CommandContext(lctx, "psql", "--no-psqlrc", "-X", "-q", "-d", e.db, "-c",
		"BEGIN; SELECT 1 FROM posture.setting_value WHERE key = '"+settings.KeyAuthInactiveDisable+"' AND bu_id IS NULL FOR UPDATE; SELECT pg_sleep(60); COMMIT;")
	holder.Env = e.adminEnv
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	pid := ""
	for deadline := time.Now().Add(10 * time.Second); pid == "" && time.Now().Before(deadline); {
		pid = e.adminQuery("SELECT coalesce(min(pid)::text, '') FROM pg_stat_activity WHERE datname = current_database() AND query LIKE '%pg_sleep(60)%' AND pid <> pg_backend_pid()")
		if pid == "" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if pid == "" {
		t.Fatal("the lock holder did not start")
	}
	release := func() {
		e.adminQuery("SELECT pg_terminate_backend(" + pid + ")")
		_ = holder.Wait()
	}
	defer cancel()

	start := time.Now()
	out, err := posture.RevertDue(ctx, pool, audit.NewMemory(), nil)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if took > posture.RevertLockTimeout+5*time.Second {
		t.Fatalf("the revert pass took %v with a row locked", took)
	}
	result := map[string]error{}
	for _, o := range out {
		result[o.ExceptionID] = o.Err
	}
	if len(out) != 2 || result[blocked.ID] == nil || result[free] != nil {
		t.Fatalf("outcomes %+v", out)
	}
	if got := exceptionState(e, blocked.ID); got != "revert_failed:1" {
		t.Fatalf("blocked exception %s", got)
	}
	if got := exceptionState(e, free); !strings.HasPrefix(got, "reverted:") {
		t.Fatalf("the other revert was held up: %s", got)
	}
	if got := e.adminQuery("SELECT severity || ':' || status FROM posture.drift_finding WHERE check_id = 'revert_failed'"); got != "critical:open" {
		t.Fatalf("revert_failed finding %q", got)
	}

	// Once the lock is gone, the retry reverts it.
	release()
	e.timeTravel("UPDATE posture.exception SET revert_next_at = now() WHERE id = '" + blocked.ID + "'")
	if out, err := posture.RevertDue(ctx, pool, audit.NewMemory(), nil); err != nil || len(out) != 1 || out[0].Err != nil {
		t.Fatalf("retry: %+v %v", out, err)
	}
}

// Repudiation and collusion: a loosening needs two people, both recorded
// on the request, the exception and the audit events, and nobody approves
// their own request. What two colluding admins obtain is bounded (it
// expires) and visible (POA&M evidence naming both).
func TestSTRIDERepudiationAndCollusion(t *testing.T) {
	e, ev, mem, _ := evaluatorFixture(t)
	ctx := context.Background()
	admin, admin2 := e.principal("admin"), e.principal("admin2")

	// Nobody approves their own loosening.
	res, err := ev.Change(ctx, admin, posture.ChangeRequest{Key: settings.KeyAuthInactiveDisable,
		Value: json.RawMessage(`"8760h0m0s"`), Explanation: "contractors"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (approvals.Service{DB: e.appPool()}).Decide(ctx, admin, res.ApprovalID, true, ""); err == nil {
		t.Fatal("a requester approved their own loosening")
	}
	if _, err := (approvals.Service{DB: e.appPool()}).Decide(ctx, admin2, res.ApprovalID, true, ""); err != nil {
		t.Fatal(err)
	}
	x, err := ev.ApplyApproved(ctx, res.ChangeID)
	if err != nil {
		t.Fatal(err)
	}

	// Both identities, on the request and on the exception.
	got := e.adminQuery("SELECT requested_by || '|' || decided_by || '|' || status FROM iam.approval_request WHERE id = '" + res.ApprovalID + "'")
	if got != admin.UserID+"|"+admin2.UserID+"|approved" || x.OwnerID != admin.UserID || x.ApprovedBy != admin2.UserID {
		t.Fatalf("request %s, exception owner %s approver %s", got, x.OwnerID, x.ApprovedBy)
	}
	// And in the audit trail: the approval decision and the exception.
	outbox := e.adminQuery(`SELECT payload->'attributes'->>'requested_by' || '|' || (payload->'attributes'->>'decided_by') FROM (SELECT id, 'audit' AS topic, body AS payload FROM audit.intake) ev
		WHERE topic = 'audit' AND payload->>'type' = 'approval.approved' AND payload->>'target' = 'approval:` + res.ApprovalID + `'`)
	if outbox != admin.UserID+"|"+admin2.UserID {
		t.Fatalf("approval audit %q", outbox)
	}
	created := mem.OfType("setting.exception_created")
	if len(created) != 1 || created[0].Attributes["owner"] != admin.UserID || created[0].Attributes["approved_by"] != admin2.UserID {
		t.Fatalf("exception audit %+v", created)
	}

	// Collusion is bounded: the exception expires within exception.max_duration.
	var maxDur string
	if err := e.posturePool().QueryRow(ctx, "SELECT value #>> '{}' FROM posture.registry_view() WHERE key = 'exception.max_duration'").Scan(&maxDur); err != nil {
		t.Fatal(err)
	}
	limit, err := time.ParseDuration(maxDur)
	if err != nil || time.Until(x.ExpiresAt) > limit {
		t.Fatalf("expires in %v, max %s (%v)", time.Until(x.ExpiresAt), maxDur, err)
	}
	// And visible: the POA&M lists it with both people.
	s, err := posture.LoadExportSnapshot(ctx, e.posturePool())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := posture.ExportPOAM(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{x.ID, `"value": "` + admin.UserID + `"`, `"value": "` + admin2.UserID + `"`} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("POA&M lacks %q", want)
		}
	}
}

// Elevation of privilege: a compromised scanner identity can report only
// deployment findings. It cannot report, or resolve, application checks,
// and its reports never touch application findings.
func TestSTRIDECompromisedScanner(t *testing.T) {
	ctx := context.Background()
	se := scannerFixture(t)
	e := se.e
	e.admin(e.db, `UPDATE posture.setting_value SET value = '"1h0m0s"' WHERE key = 'session.idle_timeout' AND bu_id IS NULL`)
	se.scan(t)
	app := func() string {
		return e.adminQuery("SELECT string_agg(check_id || ':' || status, ',' ORDER BY check_id) FROM posture.drift_finding WHERE kind = 'app'")
	}
	before := app()
	if !strings.Contains(before, posture.CheckRowMAC+":open") {
		t.Fatalf("app findings %q", before)
	}
	now := time.Now().UnixMilli()
	report := func(checks []string, findings ...*posturev1.DeploymentFinding) error {
		return se.report(ctx, &posturev1.ScanReport{ScannerInstance: "posture-scanner-0", StartedUnixMs: now - 1000, FinishedUnixMs: now,
			ChecksRun: checks, Findings: findings})
	}

	// Claim to have run application checks with nothing found (to resolve
	// them), or report application findings: refused.
	for name, err := range map[string]error{
		"resolve row_mac_mismatch":     report([]string{posture.CheckRowMAC}),
		"resolve unapproved_deviation": report([]string{posture.CheckDeviation}),
		"resolve revert_failed":        report([]string{"revert_failed"}),
		"report hard_floor_violation": report([]string{posture.CheckHardFloor}, &posturev1.DeploymentFinding{CheckId: posture.CheckHardFloor,
			Severity: "low", Controls: []string{"CM-6"}, Subject: "setting:tls.min_version", DetailJson: `{}`, Remediation: "none"}),
	} {
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A valid report (every deployment check, nothing found) leaves the
	// application findings alone.
	if err := report([]string{"image_digests", "network_policy", "pod_hardening", "pod_security_admission", "platform_rbac",
		"plaintext_secrets", "signature_admission", "storage_encryption", "tls_endpoints"}); err != nil {
		t.Fatal(err)
	}
	if after := app(); after != before {
		t.Fatalf("a scanner report changed application findings: %q -> %q", before, after)
	}
	// Its findings are deployment findings, whatever they claim to be about.
	if err := report([]string{"pod_hardening"}, &posturev1.DeploymentFinding{CheckId: "pod_hardening", Severity: "low",
		Controls: []string{"CM-7"}, Subject: "setting:tls.min_version", DetailJson: `{}`, Remediation: "x"}); err != nil {
		t.Fatal(err)
	}
	if got := e.adminQuery("SELECT kind FROM posture.drift_finding WHERE check_id = 'pod_hardening' AND status = 'open'"); got != "deployment" {
		t.Fatalf("scanner finding kind %q", got)
	}
}
