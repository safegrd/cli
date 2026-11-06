package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/safegrd/cli/pkg/crypto"
	"github.com/safegrd/cli/pkg/diskspace"
	"github.com/safegrd/cli/pkg/dump"
	"github.com/safegrd/cli/pkg/model"
	"github.com/safegrd/cli/pkg/storage"
)

// Verifier executes automated sandbox restore tests against stored snapshots.
type Verifier struct {
	storage     storage.StorageProvider
	serverURL   string
	serverToken string
	// createdRoles are the roles the last sandbox restore created, for the
	// sandbox's cleanup to drop with everything else the drill made.
	createdRoles []string
	// KeepFailedSandbox leaves a failed drill's sandbox as it was, for a
	// person to look at; the report says so (SandboxKept). sandboxDrill is
	// set by the drills that restore into a database.
	KeepFailedSandbox bool
	sandboxDrill      bool
	// Checks are the customer's own drill checks, run against the sandbox
	// after a restore into a database (drill.checks). A drill in memory has
	// no database to run them in.
	Checks []model.DrillCheck
	// Unreported runs the restore without sending its report: verify
	// --query restores to read rows for a person, which is not a drill.
	Unreported bool
	// notRecorded is why the last report did not reach the remote server's
	// record, or nil (NotRecorded).
	notRecorded error
	// storageFailed is set when the last drill failed because the storage
	// would not give the snapshot back, as opposed to a restore that failed.
	storageFailed bool
	// Erasures is the storage a snapshot's erasure record is kept in, which
	// a drill of a snapshot that names one reads and replays.
	Erasures storage.Objects
	// SourceBucket names the copy this verifier reads, when it reads one of
	// the surface's other buckets; the report and its hash name it.
	SourceBucket string
	// Parallel is how many connections a sandbox drill of an incremental
	// PostgreSQL run loads its tables over, as a restore does; 0 is 4, 1
	// loads them in one transaction.
	Parallel int
}

// StorageError is a drill that could not read its snapshot from storage.
type StorageError struct{ Err error }

func (e *StorageError) Error() string { return e.Err.Error() }
func (e *StorageError) Unwrap() error { return e.Err }

// StorageFailed reports whether the last drill's report failed because the
// snapshot could not be read from storage.
func (v *Verifier) StorageFailed() bool { return v.storageFailed }

// CreatedRoles are the roles the last sandbox restore created on the
// sandbox's cluster, which a kept sandbox's later reset drops.
func (v *Verifier) CreatedRoles() []string { return v.createdRoles }

// NewVerifier creates a Fire Drill restore verifier.
func NewVerifier(storage storage.StorageProvider, serverURL string) *Verifier {
	return &Verifier{
		storage:   storage,
		serverURL: serverURL,
	}
}

// SetServerToken configures the bearer token for authenticating verification reports.
func (v *Verifier) SetServerToken(token string) {
	v.serverToken = token
}

// RunFireDrill executes a complete test restore into an ephemeral target database,
// verifying table counts, row counts, extensions, and schema integrity.
func (v *Verifier) RunFireDrill(ctx context.Context, snapshotID, privateKey, sandboxTargetURL string) (*model.VerificationReport, error) {
	startTime := time.Now()
	v.sandboxDrill = true

	// 1. Download metadata manifest
	meta, err := v.storage.DownloadMetadata(ctx, snapshotID)
	if err != nil {
		return nil, &StorageError{fmt.Errorf("failed to fetch snapshot metadata: %w", err)}
	}
	rec := v.fetchRecord(ctx, snapshotID)

	if !meta.SurfaceType.IsDatabase() {
		return nil, fmt.Errorf("active sandbox Fire Drill requires a database snapshot; for %s restore it in memory: safegrd verify --snapshot %s --in-memory", meta.SurfaceType, snapshotID)
	}
	kind := meta.SurfaceType
	if kind == "" {
		kind = model.SurfaceTypePostgres
	}
	if dump.SurfaceTypeOfURL(sandboxTargetURL) != kind {
		return nil, fmt.Errorf("snapshot %s is a %s snapshot; its sandbox must be a %s database too", snapshotID, meta.SurfaceType, meta.SurfaceType)
	}
	// Never restore over data: a sandbox that holds tables is not a sandbox,
	// and it may be production.
	if err := CheckSandboxEmpty(ctx, sandboxTargetURL); err != nil {
		return nil, err
	}

	report := &model.VerificationReport{
		SourceBucket:   v.SourceBucket,
		VerificationID: "verif-" + uuid.New().String()[:8],
		SnapshotID:     snapshotID,
		NodeID:         meta.NodeID,
		SurfaceType:    model.SurfaceTypePostgres,
		DatabaseName:   meta.DatabaseName,
		StartedAt:      startTime,
		SandboxEngine:  "ephemeral-postgres-sandbox",
		Status:         model.VerificationStatusRunning,
	}
	if kind != model.SurfaceTypePostgres {
		report.SurfaceType, report.SandboxEngine = kind, sandboxEngineName(kind, meta)
	}

	// 2. Download encrypted snapshot ciphertext
	cipherStream, err := v.storage.DownloadSnapshot(ctx, snapshotID)
	if err != nil {
		v.storageFailed = true
		v.failEarly(ctx, report, startTime, fmt.Sprintf("failed downloading snapshot: %v", err))
		return report, nil
	}
	defer cipherStream.Close()

	// 3. Streaming Decryption Pipe
	plainReader, plainWriter := io.Pipe()
	decryptErrChan := make(chan error, 1)
	var decMetrics *crypto.StreamMetrics

	go func() {
		metrics, err := crypto.DecryptStreamLimit(cipherStream, plainWriter, privateKey, meta.RawSizeBytes)
		decMetrics = metrics
		if err != nil {
			_ = plainWriter.CloseWithError(err)
			decryptErrChan <- err
			return
		}
		_ = plainWriter.Close()
		decryptErrChan <- nil
	}()

	// 4. Restore into ephemeral sandbox database
	restorer := dump.NewRestorer(dump.EngineTypeNative, sandboxTargetURL)
	v.createdRoles = nil
	_, restoreErr := restorer.Restore(ctx, plainReader)
	var cronJobs []dump.CronJobResult
	if native, ok := restorer.(*dump.NativeRestorer); ok {
		v.createdRoles = native.CreatedRoles
		cronJobs = native.CronJobs
	}
	// A restore that stops early leaves the rest of the stream unread, and
	// the decrypting goroutine blocked on it forever. Read it out, so the
	// digest is still checked and the restore's own error is the one reported.
	_, _ = io.Copy(io.Discard, plainReader)

	if err := <-decryptErrChan; err != nil {
		v.failEarly(ctx, report, startTime, fmt.Sprintf("decryption verification failed: %v", err))
		return report, nil
	}

	// 4b. Hold the decrypted stream to the digest recorded at backup time.
	if msg := v.checkDigests(report, meta, rec, decMetrics); msg != "" {
		v.failEarly(ctx, report, startTime, msg)
		return report, nil
	}

	if restoreErr != nil {
		v.failEarly(ctx, report, startTime, fmt.Sprintf("restore execution failed: %v", restoreErr))
		return report, nil
	}

	// 5. Count what the sandbox now holds, exactly.
	restoredMeta, err := inspectSandbox(ctx, sandboxTargetURL, meta)
	if err != nil {
		v.failEarly(ctx, report, startTime, fmt.Sprintf("sandbox inspection failed: %v", err))
		return report, nil
	}

	allPassed := sandboxAssertions(report, meta, restoredMeta)
	if a := dataCheck(ctx, kind, sandboxTargetURL); a.Name != "" {
		report.Assertions = append(report.Assertions, a)
		allPassed = allPassed && a.Holds()
	}
	if a, ok := cronJobsAssertion(meta, cronJobs); ok {
		report.Assertions = append(report.Assertions, a)
		allPassed = allPassed && a.Passed
	}
	failedChecks := v.runChecks(ctx, report, sandboxTargetURL, meta.CreatedAt)

	report.CompletedAt = time.Now()
	report.DurationMs = drillMilliseconds(report.CompletedAt.Sub(startTime))

	if allPassed && len(failedChecks) == 0 {
		report.Status = model.VerificationStatusPassed
		report.CertificateHash = computeCertificateHash(report)
	} else {
		report.Status = model.VerificationStatusFailed
		report.ErrorMessage = drillFailureMessage(allPassed, failedChecks, len(v.Checks))
	}

	// 7. Submit certificate report to SafeGrd remote server
	v.sendReport(ctx, report)

	return report, nil
}

// sandboxAssertions holds what a sandbox now holds to what the backup
// recorded: tables, rows, extensions and the schema's fidelity.
func sandboxAssertions(report *model.VerificationReport, meta, restoredMeta *model.SnapshotMetadata) bool {
	report.TablesRestored = restoredMeta.TotalTables
	report.RowsRestored = restoredMeta.TotalRows
	report.ExtensionsBooted = restoredMeta.Extensions

	allPassed := true

	// Assertion A: Table count match
	tableMatch := model.AssertionResult{
		Name:     "TableCountMatch",
		Expected: fmt.Sprintf("%d tables", meta.TotalTables),
		Actual:   fmt.Sprintf("%d tables", restoredMeta.TotalTables),
		Passed:   meta.TotalTables == restoredMeta.TotalTables,
	}
	if !tableMatch.Passed {
		allPassed = false
		tableMatch.Message = "Restored table count does not match snapshot metadata"
	}
	report.Assertions = append(report.Assertions, tableMatch)

	// Assertion B: Row count match
	rowMatch := model.AssertionResult{
		Name:     "RowCountMatch",
		Expected: fmt.Sprintf("%d rows", meta.TotalRows),
		Actual:   fmt.Sprintf("%d rows", restoredMeta.TotalRows),
		Passed:   meta.TotalRows == restoredMeta.TotalRows,
	}
	if !rowMatch.Passed {
		allPassed = false
		rowMatch.Message = "Restored total row count mismatch"
	}
	report.Assertions = append(report.Assertions, rowMatch)

	// Assertion B2: each table's rows, by name, so a drill says which table
	// did not come back and the remote server can show each table's last
	// drill. The totals above decide the drill; these say where.
	restoredRows := map[string]int64{}
	for _, t := range restoredMeta.TableStats {
		restoredRows[t.Schema+"."+t.TableName] = t.RowCount
	}
	for _, t := range meta.TableStats {
		key := t.Schema + "." + t.TableName
		got, ok := restoredRows[key]
		if !ok {
			allPassed = false
			report.Assertions = append(report.Assertions, model.AssertionResult{
				Name: "Table Existence: " + key, Expected: "table in the sandbox", Actual: "missing",
				Message: "The table did not come back in the sandbox",
			})
			continue
		}
		a := model.AssertionResult{Name: "Row Count: " + key, Passed: got == t.RowCount,
			Expected: fmt.Sprintf("%d rows", t.RowCount), Actual: fmt.Sprintf("%d rows", got)}
		if !a.Passed {
			allPassed = false
			a.Message = "The table's rows in the sandbox are not the rows the backup counted"
		}
		report.Assertions = append(report.Assertions, a)
	}

	// Assertion B3: each table's newest row, where the backup recorded one.
	newest, newestPassed := newestRowAssertions(meta, restoredMeta)
	report.Assertions = append(report.Assertions, newest...)
	if !newestPassed {
		allPassed = false
	}

	// Assertion C: Extension boot match
	extMatch := model.AssertionResult{
		Name:     "ExtensionBootCheck",
		Expected: fmt.Sprintf("%v", meta.Extensions),
		Actual:   fmt.Sprintf("%v", restoredMeta.Extensions),
		Passed:   len(restoredMeta.Extensions) >= len(meta.Extensions),
	}
	if !extMatch.Passed {
		allPassed = false
		extMatch.Message = "One or more database extensions failed to boot in sandbox"
	}
	report.Assertions = append(report.Assertions, extMatch)

	// Assertion D: the schema is one a restore rebuilds the database from.
	fidelity := dump.SchemaFidelity(meta)
	if !fidelity.Passed {
		allPassed = false
	}
	report.Assertions = append(report.Assertions, fidelity)
	if lo, ok := dump.LargeObjectsLeftOut(meta); ok {
		allPassed = false
		report.Assertions = append(report.Assertions, lo)
	}
	return allPassed
}

// cronJobsAssertion holds the pg_cron jobs a sandbox restore created, turned
// off, to the ones the backup counted. A job pg_cron refused fails the drill:
// a restore would not bring it back either. One the sandbox could not
// schedule at all (no pg_cron there, or pg_cron runs from another database)
// is said and passes, because that is the sandbox's, not the backup's. ok is
// false for a snapshot with no jobs.
func cronJobsAssertion(meta *model.SnapshotMetadata, jobs []dump.CronJobResult) (a model.AssertionResult, ok bool) {
	if meta.CronJobs == 0 && len(jobs) == 0 {
		return a, false
	}
	a = model.AssertionResult{Name: "CronJobsRestored", Expected: fmt.Sprintf("%d pg_cron jobs created, turned off", meta.CronJobs)}
	created, refused := 0, []string{}
	var notHere string
	for _, j := range jobs {
		switch {
		case j.Created:
			created++
		case j.Refused:
			refused = append(refused, j.Label()+": "+j.Why)
		default:
			notHere = j.Why
		}
	}
	switch {
	case len(jobs) != meta.CronJobs:
		a.Actual = fmt.Sprintf("%d in the archive", len(jobs))
		a.Message = "The archive does not carry the pg_cron jobs the backup counted"
	case len(refused) > 0:
		a.Actual = fmt.Sprintf("%d created, %d refused", created, len(refused))
		a.Message = "pg_cron refused " + strings.Join(refused, "; ")
	case created < len(jobs):
		a.Passed = true
		a.Actual = fmt.Sprintf("%d created", created)
		a.Message = "Not checked in this sandbox: " + notHere
	default:
		a.Passed = true
		a.Actual = fmt.Sprintf("%d created, turned off", created)
	}
	return a, true
}

// RunDryRestore downloads the encrypted snapshot from storage (S3 or local),
// decrypts it in memory with the Age private key, and verifies table counts, row counts,
// column counts, and extensions using the pure Go dry restore engine.
func (v *Verifier) RunDryRestore(ctx context.Context, snapshotID, privateKey string) (*model.VerificationReport, *dump.DryRestoreResult, error) {
	startTime := time.Now()

	// 1. Download metadata manifest from storage
	meta, err := v.storage.DownloadMetadata(ctx, snapshotID)
	if err != nil {
		return nil, nil, &StorageError{fmt.Errorf("failed to fetch snapshot metadata: %w", err)}
	}
	rec := v.fetchRecord(ctx, snapshotID)

	surface := meta.SurfaceType
	if surface == "" {
		surface = model.SurfaceTypePostgres
	}
	// A SQLite drill writes the database out and opens it, in the system
	// temporary directory.
	if surface == model.SurfaceTypeSQLite {
		if err := diskspace.CheckFreeSpace(os.TempDir(), meta.RawSizeBytes, "a Fire Drill of "+snapshotID+", which writes the database out",
			"free some space, or set TMPDIR to a larger disk"); err != nil {
			return nil, nil, &DrillBlockedError{Err: err}
		}
	}

	report := &model.VerificationReport{
		SourceBucket:   v.SourceBucket,
		VerificationID: "verif-dry-" + uuid.New().String()[:8],
		SnapshotID:     snapshotID,
		NodeID:         meta.NodeID,
		SurfaceType:    surface,
		DatabaseName:   meta.DatabaseName,
		StartedAt:      startTime,
		SandboxEngine:  "in-memory-dry-restore",
		Status:         model.VerificationStatusRunning,
	}

	// 2. Download encrypted snapshot ciphertext from storage
	cipherStream, err := v.storage.DownloadSnapshot(ctx, snapshotID)
	if err != nil {
		v.storageFailed = true
		v.failEarly(ctx, report, startTime, fmt.Sprintf("failed downloading snapshot from storage: %v", err))
		return report, nil, nil
	}
	defer cipherStream.Close()

	// 3. Streaming Decryption Pipe
	plainReader, plainWriter := io.Pipe()
	decryptErrChan := make(chan error, 1)
	var decMetrics *crypto.StreamMetrics

	go func() {
		metrics, err := crypto.DecryptStreamLimit(cipherStream, plainWriter, privateKey, meta.RawSizeBytes)
		decMetrics = metrics
		if err != nil {
			_ = plainWriter.CloseWithError(err)
			decryptErrChan <- err
			return
		}
		_ = plainWriter.Close()
		decryptErrChan <- nil
	}()

	// 4. Run In-Memory Dry Restore Inspector based on Surface Type
	var (
		dryResult   *dump.DryRestoreResult
		fileResult  *dump.FileDryRestoreResult
		emailResult *dump.EmailDryRestoreResult
		dryErr      error
	)

	switch surface {
	case model.SurfaceTypeFiles:
		fileInspector := dump.NewFileRestorer()
		fileResult, dryErr = fileInspector.InspectFileArchive(ctx, plainReader, meta)
	case model.SurfaceTypeEmail:
		emailInspector := dump.NewEmailRestorer()
		emailResult, dryErr = emailInspector.InspectEmailArchive(ctx, plainReader, meta)
	case model.SurfaceTypeMySQL:
		dryResult, dryErr = dump.InspectMySQLArchive(ctx, plainReader)
	case model.SurfaceTypeWordPress:
		dryResult, dryErr = dump.InspectWordPressArchive(ctx, plainReader)
	case model.SurfaceTypeMongoDB:
		dryResult, dryErr = dump.InspectMongoArchive(ctx, plainReader)
	case model.SurfaceTypeSQLite:
		dryResult, dryErr = dump.InspectSQLiteArchive(ctx, plainReader)
	default:
		dryInspector := dump.NewDryRestorer()
		dryResult, dryErr = dryInspector.InspectArchive(ctx, plainReader)
	}
	_, _ = io.Copy(io.Discard, plainReader) // as above: an inspection may stop early

	// Check decryption status
	if decErr := <-decryptErrChan; decErr != nil {
		report.Status = model.VerificationStatusFailed
		why, expected, actual := explainDecryptError(decErr)
		report.ErrorMessage = why
		report.Assertions = append(report.Assertions, model.AssertionResult{
			Name:     "DecryptionIntegrity",
			Passed:   false,
			Expected: expected,
			Actual:   actual,
			Message:  why,
		})
		v.failEarly(ctx, report, startTime, report.ErrorMessage)
		return report, dryResult, nil
	}

	report.Assertions = append(report.Assertions, model.AssertionResult{
		Name:     "DecryptionIntegrity",
		Passed:   true,
		Expected: "Age X25519 payload authenticates and decrypts cleanly",
		Actual:   "Decrypted with the private key",
	})

	// Hold the decrypted stream to the digest recorded at backup time.
	if msg := v.checkDigests(report, meta, rec, decMetrics); msg != "" {
		v.failEarly(ctx, report, startTime, msg)
		return report, dryResult, nil
	}

	if dryErr != nil {
		v.failEarly(ctx, report, startTime, fmt.Sprintf("dry restore archive inspection error: %v", dryErr))
		return report, dryResult, nil
	}

	// Transfer dry assertions and stats
	report.CompletedAt = time.Now()
	report.DurationMs = drillMilliseconds(report.CompletedAt.Sub(startTime))

	switch surface {
	case model.SurfaceTypeFiles:
		if fileResult != nil {
			report.TotalItems = fileResult.TotalFiles
			report.TotalContainers = fileResult.TotalDirectories
			report.TablesRestored = fileResult.TotalDirectories
			report.RowsRestored = fileResult.TotalFiles
			report.Assertions = append(report.Assertions, fileResult.Assertions...)

			if fileResult.Passed {
				report.Status = model.VerificationStatusPassed
				report.CertificateHash = computeCertificateHash(report)
			} else {
				report.Status = model.VerificationStatusFailed
				report.ErrorMessage = fileResult.ErrorMessage
				if report.ErrorMessage == "" {
					report.ErrorMessage = "One or more assertions failed during file archive dry restore"
				}
			}
		} else {
			report.Status = model.VerificationStatusFailed
			report.ErrorMessage = "no file dry restore inspection results generated"
		}
	case model.SurfaceTypeEmail:
		if emailResult != nil {
			report.TotalItems = emailResult.TotalEmails
			report.TotalContainers = emailResult.TotalFolders
			report.TablesRestored = emailResult.TotalFolders
			report.RowsRestored = emailResult.TotalEmails
			report.Assertions = append(report.Assertions, emailResult.Assertions...)

			if emailResult.Passed {
				report.Status = model.VerificationStatusPassed
				report.CertificateHash = computeCertificateHash(report)
			} else {
				report.Status = model.VerificationStatusFailed
				report.ErrorMessage = emailResult.ErrorMessage
				if report.ErrorMessage == "" {
					report.ErrorMessage = "One or more assertions failed during email archive dry restore"
				}
			}
		} else {
			report.Status = model.VerificationStatusFailed
			report.ErrorMessage = "no email dry restore inspection results generated"
		}
	default:
		if dryResult != nil {
			report.TotalItems = dryResult.TotalRows
			report.TotalContainers = dryResult.TotalTables
			report.TablesRestored = dryResult.TotalTables
			report.RowsRestored = dryResult.TotalRows
			report.ExtensionsBooted = dryResult.Extensions
			report.Assertions = append(report.Assertions, dryResult.Assertions...)

			if dryResult.Passed {
				report.Status = model.VerificationStatusPassed
				report.CertificateHash = computeCertificateHash(report)
			} else {
				report.Status = model.VerificationStatusFailed
				report.ErrorMessage = dryResult.ErrorMessage
				if report.ErrorMessage == "" {
					report.ErrorMessage = "One or more assertions failed during in-memory dry restore"
				}
			}
		} else {
			report.Status = model.VerificationStatusFailed
			report.ErrorMessage = "no dry restore inspection results generated"
		}
	}

	// Unconditional: submitReport says so when there is no server, rather than
	// a drill quietly existing only on this screen.
	v.sendReport(ctx, report)

	return report, dryResult, nil
}

// failEarly records a drill that failed before its assertions ran (the
// snapshot could not be read, decrypted or restored) and reports it, so a
// drill that could not even start is on the record as a failure rather than
// missing from it. It carries a certificate hash like any other report,
// because the next record links to it.
func (v *Verifier) failEarly(ctx context.Context, report *model.VerificationReport, started time.Time, msg string) {
	report.Status = model.VerificationStatusFailed
	report.ErrorMessage = msg
	report.CompletedAt = time.Now()
	report.DurationMs = drillMilliseconds(report.CompletedAt.Sub(started))
	report.CertificateHash = computeCertificateHash(report)
	v.sendReport(ctx, report)
}

// sendReport submits a drill's report and keeps the answer for NotRecorded.
func (v *Verifier) sendReport(ctx context.Context, report *model.VerificationReport) {
	v.notRecorded = v.submitReport(ctx, report)
}

// NotRecorded is why the remote server has no record of the last drill's
// report, or nil when it recorded it or the run sends none (Unreported). The
// warning is printed to stderr when it happens. A caller that shows the
// certificate checks this first: one the remote server never received is
// not on the console or in the attestation record.
func (v *Verifier) NotRecorded() error { return v.notRecorded }

// submitReport sends the report to the remote server. It returns nil when
// the server recorded it, and otherwise why not, after saying so on stderr.
func (v *Verifier) submitReport(ctx context.Context, report *model.VerificationReport) error {
	// Not part of the certificate hash, so it is set here, where every
	// drill's report passes.
	if v.sandboxDrill && v.KeepFailedSandbox && report.Status != model.VerificationStatusPassed {
		report.SandboxKept = true
	}
	if v.Unreported {
		return nil
	}
	if v.serverURL == "" {
		fmt.Fprintf(os.Stderr, "\nWarning: Not recorded: no remote server configured for this run.\n"+
			"    The verification above is real; nothing outside this machine knows it happened.\n")
		return errors.New("no remote server configured")
	}
	if v.serverToken == "" {
		fmt.Fprintf(os.Stderr, "\nWarning: NOT RECORDED: no server.token in this config, so the remote server cannot be told.\n"+
			"    The verification above is real; nothing outside this machine knows it happened.\n")
		return fmt.Errorf("no server.token in this config")
	}

	data, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nWarning: NOT RECORDED: could not encode the verification: %v\n", err)
		return fmt.Errorf("could not encode the report: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", v.serverURL+"/api/v1/verifications", bytes.NewReader(data))
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nWarning: NOT RECORDED: %v\n", err)
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+v.serverToken)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nWarning: NOT RECORDED: could not reach %s: %v\n"+
			"    The verification itself is valid and shown above, but the remote server\n"+
			"    has no record of it.\n", v.serverURL, err)
		return fmt.Errorf("could not reach %s: %w", v.serverURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusPaymentRequired {
		var body struct {
			Error        string `json:"error"`
			NextDrillDue string `json:"next_drill_due"`
		}
		// An unreadable body leaves both fields empty, and the message
		// below still says the drill was not recorded.
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&body); err != nil {
			body.Error, body.NextDrillDue = "", ""
		}
		fmt.Fprint(os.Stderr, notRecordedByPlan(body.Error, body.NextDrillDue))
		why := strings.TrimSpace(body.Error)
		if why == "" {
			why = "the plan does not record this drill"
		}
		return fmt.Errorf("HTTP 402: %s", why)
	}

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var body struct {
			Error string `json:"error"`
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = json.Unmarshal(raw, &body)
		detail := body.Error
		if detail == "" {
			detail = strings.TrimSpace(string(raw))
		}
		fmt.Fprintf(os.Stderr, "\nWarning: NOT RECORDED: %s rejected the verification: HTTP %d %s\n"+
			"    The drill itself is valid and shown above.\n",
			v.serverURL, resp.StatusCode, detail)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, detail)
	}
	return nil
}

// notRecordedByPlan says why the remote server declined to record a drill
// under the organization's plan, and what to do next. When the server names
// the next due time, that is all the operator needs, so the message is built
// from it; otherwise the server's own reason is passed on.
func notRecordedByPlan(reason, nextDue string) string {
	var b strings.Builder
	b.WriteString("\nWarning: Not recorded by the remote server (HTTP 402). The drill above ran and its result stands.\n")
	if due, err := time.Parse(time.RFC3339, nextDue); err == nil {
		fmt.Fprintf(&b, "    The plan records one drill per interval on this surface, and the next is due %s.\n",
			due.UTC().Format("2006-01-02 15:04 MST"))
		b.WriteString("    Run it again after that, or leave it to the daemon.\n")
		return b.String()
	}
	if reason = strings.TrimSpace(reason); reason != "" {
		fmt.Fprintf(&b, "    Reason: %s\n", reason)
	}
	b.WriteString("    Run 'safegrd org' to see what the plan includes.\n")
	return b.String()
}

// computeCertificateHash is the value the attestation chain links against:
// the next record's PrevHash is the previous record's CertificateHash.
func computeCertificateHash(r *model.VerificationReport) string {
	payload := fmt.Sprintf("CERT:%s:%s:%s:%d:%d:%d",
		r.VerificationID, r.SnapshotID, r.NodeID,
		r.TablesRestored, r.RowsRestored, r.CompletedAt.Unix())
	// A drill that ran the customer's checks covers their results too, so
	// the signed record fixes what each check returned.
	if d := checksDigest(r); d != "" {
		payload += ":CHECKS:" + d
	}
	if d := dataChecksDigest(r); d != "" {
		payload += ":DATA:" + d
	}
	if r.External != nil {
		payload += ":EXTERNAL:" + r.External.URI + ":" + r.ExternalSha256
	}
	if r.SourceBucket != "" {
		payload += ":SOURCE:" + r.SourceBucket
	}
	h := sha256.Sum256([]byte(payload))
	return "cert_sg_" + hex.EncodeToString(h[:])
}

// legacyDigestExplanation distinguishes a snapshot written before the digest
// fix from an actually corrupt one.
//
// Older CLI versions recorded the ciphertext digest in Sha256Checksum.
// If the manifest digest matches the ciphertext, this is a legacy snapshot
// and the backup payload is sound.
func legacyDigestExplanation(decMetrics *crypto.StreamMetrics, expected, source string) string {
	if decMetrics.EncryptedSha256 != "" && decMetrics.EncryptedSha256 == expected {
		return fmt.Sprintf(
			"this snapshot was written before 2026-09-21, when the manifest recorded the digest of the "+
				"ciphertext (%s) rather than of the data. The backup itself decrypted cleanly and is intact; "+
				"it cannot be digest-verified against the restored stream. Snapshots taken since then can be",
			expected)
	}
	return fmt.Sprintf("cryptographic digest mismatch: raw sha256 (%s) != %s sha256 (%s)",
		decMetrics.RawSha256, source, expected)
}

// inspectSandbox counts every table a drill restored into its sandbox.
func inspectSandbox(ctx context.Context, sandboxURL string, meta *model.SnapshotMetadata) (*model.SnapshotMetadata, error) {
	if dump.IsSQLiteURL(sandboxURL) {
		path, err := dump.SQLitePath(sandboxURL)
		if err != nil {
			return nil, err
		}
		counts, err := dump.SQLiteCountRows(ctx, path)
		if err != nil {
			return nil, err
		}
		restored := &model.SnapshotMetadata{SurfaceType: model.SurfaceTypeSQLite, DatabaseName: meta.DatabaseName}
		for _, t := range meta.TableStats {
			restored.TableStats = append(restored.TableStats, model.TableStat{Schema: t.Schema, TableName: t.TableName, RowCount: counts[t.TableName]})
		}
		restored.CalculateTotals()
		return restored, nil
	}
	if dump.IsMongoURL(sandboxURL) {
		client, db, err := dump.OpenMongo(ctx, sandboxURL)
		if err != nil {
			return nil, err
		}
		defer func() { _ = client.Disconnect(context.Background()) }()
		counts, err := dump.MongoCountDocuments(ctx, db, meta)
		if err != nil {
			return nil, err
		}
		restored := &model.SnapshotMetadata{SurfaceType: model.SurfaceTypeMongoDB, DatabaseName: meta.DatabaseName}
		for _, t := range meta.TableStats {
			restored.TableStats = append(restored.TableStats, model.TableStat{Schema: t.Schema, TableName: t.TableName, RowCount: counts[t.TableName]})
		}
		restored.CalculateTotals()
		return restored, nil
	}
	if dump.IsMySQLURL(sandboxURL) {
		db, err := dump.OpenMySQL(sandboxURL)
		if err != nil {
			return nil, err
		}
		defer db.Close()
		counts, err := dump.MySQLCountRows(ctx, db, meta)
		if err != nil {
			return nil, err
		}
		restored := &model.SnapshotMetadata{SurfaceType: model.SurfaceTypeMySQL, DatabaseName: meta.DatabaseName}
		for _, t := range meta.TableStats {
			restored.TableStats = append(restored.TableStats, model.TableStat{Schema: t.Schema, TableName: t.TableName, RowCount: counts[t.TableName]})
		}
		restored.CalculateTotals()
		return restored, nil
	}
	inspector, err := dump.NewInspector(sandboxURL)
	if err != nil {
		return nil, fmt.Errorf("connecting to restored sandbox failed: %w", err)
	}
	defer inspector.Close()
	restored, err := inspector.Inspect(ctx, meta.DatabaseName)
	if err != nil {
		return nil, err
	}
	if err := inspector.CountRowsExactly(ctx, restored); err != nil {
		return nil, err
	}
	if err := readSandboxNewestRows(ctx, sandboxURL, meta, restored); err != nil {
		return nil, err
	}
	return restored, nil
}

// drillMilliseconds rounds a drill's duration up to whole milliseconds. A drill
// of a small tree finishes in microseconds, and a signed report that says it
// took 0 ms reads as a drill that never ran.
func drillMilliseconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64((d + time.Millisecond - 1) / time.Millisecond)
}

// explainDecryptError names what a failed decryption means, and the error
// clipped to printable text. A snapshot replaced in storage failed with the
// first kilobyte of its binary header in the message, twice, under the words
// "Age private key decryption failed": the key was blamed for a changed file.
func explainDecryptError(err error) (why, expected, actual string) {
	raw := err.Error()
	clean := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, raw)
	// age quotes the bytes it could not parse; they say nothing to a person.
	if i := strings.Index(clean, ": unexpected intro"); i >= 0 {
		clean = clean[:i]
	}
	if len(clean) > 160 {
		clean = clean[:160] + "..."
	}
	switch {
	case strings.Contains(raw, "no identity matched"):
		return "the key on this host is not the key this snapshot was encrypted to",
			"a key this snapshot was encrypted to", clean
	case strings.Contains(raw, "header"), strings.Contains(raw, "intro"),
		strings.Contains(raw, "payload"), strings.Contains(raw, "chunk"), strings.Contains(raw, "authentication"):
		return "the stored snapshot is not what was written at backup time: its encryption does not check out, " +
				"so it was changed or corrupted in storage. The key is not the problem",
			"the snapshot as it was written at backup time", "a file whose encryption does not check out"
	}
	return "decryption failed: " + clean, "a snapshot that decrypts with this host's key", clean
}

// sandboxEngineName is the sandbox a drill restored into, as its record says
// it: a MariaDB snapshot restores into MariaDB, though its surface type is
// mysql, and the record said "ephemeral-mysql-sandbox" for it.
func sandboxEngineName(kind model.SurfaceType, meta *model.SnapshotMetadata) string {
	engine := string(kind)
	if kind == model.SurfaceTypeMySQL && meta != nil && strings.Contains(strings.ToLower(meta.ServerVersion), "mariadb") {
		engine = "mariadb"
	}
	return "ephemeral-" + engine + "-sandbox"
}
