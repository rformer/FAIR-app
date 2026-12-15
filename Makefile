export GOFIPS140 ?= v1.0.0
export CGO_ENABLED ?= 0

.PHONY: build test test-db test-stride migrate lint fmt vet image clean

build:
	go build -trimpath -o bin/iam ./cmd/iam

test:
	CGO_ENABLED=1 go test -race -count=1 ./...

# Requires PostgreSQL 16+ and psql. Provide an admin connection via libpq vars, e.g.
#   make test-db PGHOST=localhost PGPORT=5432 PGUSER=postgres PGPASSWORD=...
# Worker tests also need a JetStream server: FAIR_TEST_NATS=nats://localhost:4222.
# The T-08 scale test runs only with FAIR_TEST_SCALE=1 (slow).
test-db:
	FAIR_TEST_PG=1 go test -count=1 -timeout 60m -v ./db/tests/

# The STRIDE suites of F-015 (T-36, design §8), F-001 (T-40, design §7) and
# F-002 (T-21, design §8), F-003 (T-15, design §8), F-004 (T-16, design §8) and
# F-005 (T-16, design §8), F-006 to F-008 (design §7), F-009 (T-15, design §7), F-010 (T-19, design §7), F-011 (T-20) F-013 (T-12, design §7), F-012 (T-19) and F-014 (T-35, design §7),
# with the database (as test-db). db/tests TestSTRIDECatalog checks that every
# threat maps to tests and that each of them is run here.
STRIDE_DB_TESTS = TestSTRIDE|TestPostureImportSigned|TestPostureNoDirectWrites|TestPostureDirectEditDetected|TestDriftDetectsDirectDBEdit|TestApprovalLifecycle|TestPostureAPIRestrictedBUHidden|TestRevertFaultInjection|TestDriftExceptionsAndMissedRevert|TestSecOpsSaaSNotifiesWeakening|TestExceptionDuration|TestRevertOnExpiry|TestScannerChannelAuthentication|TestSAMLLoginEndToEnd|TestLoginTicketRedemption|TestGatewaySessionCookieAndStorage|TestGatewayTimeouts|TestGatewayRevocation|TestGatewayCSRF|TestNetworkBinding|TestGatewayProxy|TestServiceAccountMTLS|TestDBContextScopesRows|TestDBContextFailsClosed|TestRLSHarness|TestAppRoleCannotBypassRLS|TestGrantSnapshotNeedsValidContext|TestScopeForms|TestNewestQuery|TestAssignmentEscalationSuite|TestCustomRole|TestSoDBlocksCustomRolesUnlessExcepted|TestAccessReviews|TestApprovalSecondAdmin|TestIDPRoutingByDomain|TestSCIMListing|TestUserAdminVisibility|TestRollupLeakage|TestRestrictedBUAdministration|TestEntitlementReport|TestSCIMBulk|TestBreakglass|TestIdPOutageRecoveryDrill|TestAssignmentScope|TestGroupMappingConflictsAndAuthority|TestAuditSubmit|TestAuditSequenceAppendRefusesForgeries|TestAuditAppendOnly|TestAuditSchemaAccess|TestAuditVerificationFindsTampering|TestAuditCheckpointCloseRefusesForgeries|TestAuditCheckpointWORMCopies|TestAuditVerificationCopiesAndArchives|TestAuditForwardSyslog|TestAuditArchive|TestAuditExportBundle|TestAuditReadsAreRecorded|TestAuditHoldAPI|TestAuditReadVisibility|TestAuditExportScope|TestAuditIntakeWaitsForTheSequencer|TestAuditCapacity|TestAuditForwardBacklogAlert|TestAccessReviews|TestDriftExceptionExpiryAgainstTrail|TestAuditApprovalEvidencePosture|TestRiskVersions|TestRiskAppendOnly|TestRiskBundle|TestRiskValidationParity|TestRiskPins|TestRiskAuditEvents|TestRiskScenariosAPI|TestInheritedRead|TestRiskMoveAndArchive|TestRiskExportImport|TestRiskSecretsRefused|TestRiskLimits|TestEstimateInbox|TestEstimateSchema|TestEstimateAcceptance|TestEstimateAuditEvents|TestQuestionSets|TestCalibration|TestEstimateLimits|TestAnalysisSchema|TestAnalysisReproduce|TestAnalysisRunFailures|TestAnalysisAuditEvents|TestAnalysisAggregates|TestAnalysisLimits|TestAnalysisRunLimits|TestAnalysisRunsAPI|TestAnalysisHistogram|TestAnalysisCompare|TestAnalysisCSV|TestAnalysisDownloadEvents|TestAnalysisResultViewLimits|TestRegister|TestAcceptance|TestNotify|TestReport|TestBenchmarkGateReports|TestIntegration|TestImport|TestProposal|TestLossEventsAndDerivations|TestConnectorRunner|TestBenchmarkGateImports|TestFramework|TestShippedFrameworks|TestControlMappings|TestCrosswalks|TestRequirementScenarios|TestBenchmarkGateFrameworks|TestTelemetryRedaction|TestUpgradeFromPreviousReleases|TestUpgradeRecords|TestRestoreGap|TestDecommission|TestLicenseLimitedState
STRIDE_UNIT_TESTS = TestVerifyRelease|TestPackagesSignedReleaseTamper|TestScannerRBACIsReadOnlyAndMatchesAccess|TestPermissionManifest|TestScannerPodHardenedAndEgressRestricted|TestNegativeCorpus|TestNameIDCommentInjection|TestReplayAndRequestSingleUse|TestTicket|TestDiscoveryRateLimit|TestRateLimitPerToken|TestCatalogMatchesCode|TestOpenAPIMatchesRoutes|TestTamperingIsDetected|TestCompare|TestArchiveTamperCorpus|TestNoSecretsInEvents|TestSTRIDEF005EngineChannel|TestSTRIDEF005EngineIsolation|TestRefusals|TestEngineManifest|TestEngineCheck|TestAnalysisCSVNeutralized|TestSTRIDEF009TLSFloor|TestSTRIDEF009Signing|TestMinimalContent|TestCheckAddr|TestResolve|TestDialChecksAndPins|TestHTTPClient|TestSignStandardWebhooks|TestWebhookSender|TestKeyring|TestSMTPSender|TestInjection|TestReadersReadNoCalibration|TestCSV|TestJSON|TestDocUnicodeAndRules|TestConnectorRefusals|TestKeyring|TestParseJSONRefusesBatches|TestValidateKinds|TestParseCatalog|TestParseProfile|TestParseMappingCollection|TestAdmissionPolicy|TestCollect|TestDryRun|TestExpireRemovesWhatNoActiveRequestBacks|TestFailsClosed|TestFilteredDropsEventsAndStatusText|TestGrantRefusesOutsideTheWindow|TestHTTPRoutePatternOnly|TestOperatorRBACReachesNoData|TestPinsEnforced|TestPromoteStops|TestProvenanceNamesSource|TestRefusesOtherKeys|TestRepositoryPinned|TestRequiredChecksCoverJobs|TestRollback|TestSTRIDEF012Admission|TestSTRIDEF012BranchProtection|TestSTRIDEF012Drift|TestSTRIDEF012InstanceIsolation|TestSTRIDEF012OperatorAccess|TestSTRIDEF012ReleaseKey|TestSTRIDEF012Reproducible|TestSTRIDEF014Verify|TestSTRIDEF014Upgrade|TestSTRIDEF014ClusterRights|TestClusterRightsRefuses|TestHookRBACCoversReads|TestUndeclaredOrMismatchedGapFails|TestSTRIDEF014Decommission|TestSTRIDEF014ChartValues|TestSTRIDEF014NoSecrets|TestSTRIDEF014License|TestSTRIDEF014BackupConfidentiality|TestSTRIDEF014NoEgress|TestVerifyMatchesVerifyRelease|TestChartOptionsPassChecks|TestChartMatchesFleet|TestPreflightMatchesDrift|TestDecisionsRefuseSecrets|TestLicenseNeverGatesSecurity
test-stride:
	go test -count=1 -run '^($(STRIDE_UNIT_TESTS))$$' ./internal/profilepkg/ ./internal/profilegen/ ./internal/scanner/ ./internal/authn/saml/ ./internal/authn/ ./internal/scim/ ./pkg/audit/ ./internal/iamapi/ ./internal/audit/integrity/ ./internal/audit/evidence/ ./internal/enginegate/ ./internal/releasemanifest/ ./internal/analysis/ ./internal/notify/ ./internal/egress/ ./internal/reports/ ./internal/reports/doc/ ./internal/report/ ./internal/integration/ ./internal/framework/ ./internal/accessctl/ ./internal/changeevidence/ ./internal/cicheck/ ./internal/fleet/ ./internal/fleetctl/ ./internal/infraplan/ ./internal/kmssign/ ./internal/pincheck/ ./internal/platformstride/ ./internal/releaseverify/ ./internal/chartgate/ ./internal/preflight/ ./internal/decommission/ ./pkg/telemetry/ ./internal/upgrade/ ./internal/credentials/ ./internal/installer/ ./internal/license/ ./internal/server/ ./internal/backup/ ./cmd/fairctl/
	FAIR_TEST_PG=1 go test -count=1 -timeout 30m -v -run '^($(STRIDE_DB_TESTS))' ./db/tests/
	cd web && node --test "src/**/*.test.ts"

# Applies the embedded migrations and release catalog as app_migrator (T-02b).
# Needs PGDATABASE, FAIR_MIGRATOR_PASSWORD_FILE and libpq connection vars;
# FAIR_ENV=development locally (production requires PGSSLMODE=verify-full).
migrate: build
	./bin/iam migrate

fmt:
	gofmt -w .

vet:
	go vet ./...

lint:
	golangci-lint run

image:
	docker build -t fair-iam:dev .

clean:
	rm -rf bin coverage.out
