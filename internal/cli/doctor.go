package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/safegrd/cli/pkg/config"
	"github.com/safegrd/cli/pkg/crypto"
	"github.com/safegrd/cli/pkg/dbca"
	"github.com/safegrd/cli/pkg/dump"
	"github.com/safegrd/cli/pkg/model"
	"github.com/spf13/cobra"
)

type CheckResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "PASS", "WARN", "FAIL"
	Message string `json:"message"`
	// Fix is the command or step that fixes a failure, when there is one.
	Fix string `json:"fix,omitempty"`
}

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Check the configuration file",
	}

	cmd.AddCommand(newConfigValidateCmd())
	return cmd
}

func newConfigValidateCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Check the config's syntax, file permissions and surfaces, without connecting to anything",
		RunE: func(cmd *cobra.Command, args []string) error {
			results := runValidationChecks(cfgFile, cfg)
			return printAndEvaluateResults("Config validation", results, jsonOut)
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "Print the results as JSON on stdout")
	return cmd
}

func newDoctorCmd() *cobra.Command {
	var jsonOut, agentProof bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check the config, keys, storage and every surface before you rely on them",
		// status was folded into doctor: "safegrd status" suggests it.
		SuggestFor: []string{"status"},
		Long: `Checks everything a backup depends on, one line each, with a fix for each failure:
- the config file and its permissions (0600 on POSIX)
- the age keypair
- the storage, and S3 Object Lock in compliance mode
- the remote server, and this host's clock against it
- every surface: its database, directory or mailbox opens with the credential
  the backup will use, a credential the remote server holds included

On an enrolled host the results are reported to the remote server, so the
console shows the host as checked before its first backup.

Exits 1 if any critical check fails.

--agent-proof checks instead whether the backups survive an AI agent on this
host: the bucket is in another account from the database, this host's storage
key cannot delete, Object Lock is in compliance mode, a drill passed within 7
days, and an agent is given a personal access token. Each failure names its fix.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Nothing to check, and checking the defaults made a storage
			// directory wherever doctor ran.
			if err := noSetupHere(); err != nil {
				msg, _, _ := strings.Cut(err.Error(), ". ")
				return printAndEvaluateResults("Doctor", []CheckResult{{Name: "Config File", Status: "FAIL",
					Message: msg, Fix: noSetupFix}}, jsonOut)
			}
			if agentProof {
				return printAndEvaluateResults("Agent-proof check", runAgentProofChecks(cfg), jsonOut)
			}
			results := runDoctorChecks(cfgFile, cfg)
			err := printAndEvaluateResults("Doctor", results, jsonOut)
			// Reported whatever the verdict: a failing host is what the
			// console most needs to know about.
			reportDoctorChecks(cfg, results, jsonOut)
			return err
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "Print the report as JSON on stdout")
	cmd.Flags().BoolVar(&agentProof, "agent-proof", false, "Check that an AI agent on this host could not destroy the backups")
	return cmd
}

func runValidationChecks(path string, c *config.CLIConfig) []CheckResult {
	var results []CheckResult

	// 1. Config file check
	resolvedPath := path
	if resolvedPath == "" {
		resolvedPath, _ = config.DefaultConfigFile()
	}
	if fi, err := os.Stat(resolvedPath); err == nil {
		if runtime.GOOS != "windows" && (fi.Mode().Perm()&0077 != 0) {
			results = append(results, CheckResult{
				Name:    "Config Permissions",
				Status:  "FAIL",
				Message: fmt.Sprintf("insecure mode %04o for %s: must be 0600; run: chmod 0600 %s", fi.Mode().Perm(), resolvedPath, resolvedPath),
			})
		} else {
			results = append(results, CheckResult{
				Name:    "Config Permissions",
				Status:  "PASS",
				Message: fmt.Sprintf("0600 verified at %s", resolvedPath),
			})
		}
	} else {
		results = append(results, CheckResult{
			Name:    "Config File",
			Status:  "WARN",
			Message: fmt.Sprintf("config file not found at %s, using defaults/environment", resolvedPath),
			Fix:     noSetupFix,
		})
	}

	// The file was refused, so c holds defaults rather than anything the
	// operator wrote. Every check below reads c, and reporting on it here would
	// say "encryption.public_key is missing (run 'safegrd init')" about a file
	// whose public key is present and unread. Stop at the refusal and name it.
	if cfgLoadErr != nil {
		results = append(results, CheckResult{
			Name:   "Configuration Load",
			Status: "FAIL",
			// The refusal itself: it names the key and what replaces it.
			Message: "the file was refused: " + cfgLoadErr.Error() + ". Nothing in it was read, so no check below this one could run",
		})
		return results
	}

	// The alert block has never been read by anything: alerts come from the
	// remote server. A host config that sets it believes it is alerting and is
	// not.
	if c.Storage.ExpireAfterLock {
		msg := "on: the daemon deletes snapshots from this bucket a day after their lock ends (never the newest, " +
			"never the last known good one). The key needs s3:DeleteObjectVersion and s3:GetObjectRetention; " +
			"run 'safegrd prune --dry-run' to see what it would do"
		status := "PASS"
		switch c.Storage.Type {
		case config.StorageTypeS3:
		case config.StorageTypeSFTP:
			msg = "on: the daemon deletes snapshots from the SFTP server a day after the date each one is kept until " +
				"(never the newest, never the last known good one); run 'safegrd prune --dry-run' to see what it would do"
		default:
			status, msg = "WARN", "set, but storage.type is not s3 or sftp: only your own S3 bucket or SFTP server is pruned"
		}
		results = append(results, CheckResult{Name: "Expire after lock", Status: status, Message: msg})
	}
	if msg := unusedAlertBlock(c); msg != "" {
		results = append(results, CheckResult{Name: "Alert Webhooks", Status: "WARN", Message: msg})
	}
	for _, msg := range ignoredConfigKeys(c) {
		results = append(results, CheckResult{Name: "Ignored Setting", Status: "WARN", Message: msg})
	}
	for _, k := range c.UnknownKeys {
		if strings.HasSuffix(k, ": alert") {
			continue // said above, with where alerts are set now
		}
		results = append(results, CheckResult{Name: "Unknown Key", Status: "WARN",
			Message: k + " is not a SafeGrd setting and is ignored (a typo falls back to the default; see safegrd.dev/docs/config)"})
	}

	// 2. Encryption Public Key
	if c.Encryption.PublicKey == "" {
		results = append(results, CheckResult{
			Name:    "Encryption Public Key",
			Status:  "FAIL",
			Message: "encryption.public_key is missing (run 'safegrd init')",
		})
	} else if !strings.HasPrefix(c.Encryption.PublicKey, "age1") {
		results = append(results, CheckResult{
			Name:    "Encryption Public Key",
			Status:  "FAIL",
			Message: "encryption.public_key is not a valid Age recipient key",
		})
	} else {
		results = append(results, CheckResult{
			Name:    "Encryption Public Key",
			Status:  "PASS",
			Message: fmt.Sprintf("valid Age public key (%s...)", c.Encryption.PublicKey[:min(12, len(c.Encryption.PublicKey))]),
		})
	}

	// 3. Storage Config
	if c.Storage.Type == config.StorageTypeS3 {
		if c.Storage.Bucket == "" {
			results = append(results, CheckResult{
				Name:    "Storage Configuration",
				Status:  "FAIL",
				Message: "storage.bucket is required for S3 storage",
			})
		} else {
			results = append(results, CheckResult{
				Name:    "Storage Configuration",
				Status:  "PASS",
				Message: fmt.Sprintf("S3 bucket %s configured", c.Storage.Bucket),
			})
		}
	} else if c.Storage.Type == config.StorageTypeHosted {
		results = append(results, CheckResult{
			Name:    "Storage Configuration",
			Status:  "PASS",
			Message: "SafeGrd hosted storage (the remote server leases it for each run)",
		})
	} else if c.Storage.Type == config.StorageTypeSFTP {
		if err := c.Storage.ValidateSFTP("storage"); err != nil {
			results = append(results, CheckResult{Name: "Storage Configuration", Status: "FAIL", Message: err.Error()})
		} else {
			results = append(results, CheckResult{Name: "Storage Configuration", Status: "PASS",
				Message: fmt.Sprintf("SFTP server %s", sftpWhere(c.Storage))})
			results = append(results, CheckResult{Name: "Object Lock", Status: "WARN",
				Message: "an SFTP server has no Object Lock, so nothing locks these backups; each is kept until the date it records"})
		}
	} else if _, err := os.Stat(resolvedPath); err != nil {
		// No config: the directory is a default nobody chose, and a PASS
		// read as if backups had somewhere to go.
		results = append(results, CheckResult{
			Name:    "Storage Configuration",
			Status:  "WARN",
			Message: "no storage configured",
			Fix:     "run 'safegrd init', or 'safegrd enroll' to use the project's storage",
		})
	} else {
		results = append(results, CheckResult{
			Name:    "Storage Configuration",
			Status:  "PASS",
			Message: fmt.Sprintf("Local storage at %s", c.Storage.LocalPath),
		})
	}

	// Schedules are checked on their own line per surface, and fail rather than
	// warn: a schedule the daemon cannot run as written is either a surface on
	// a cadence nobody chose or, below the floor, a bill in undeletable
	// objects. The daemon still runs it safely; this is where the
	// operator finds out.
	if strings.TrimSpace(c.Defaults.Schedule) != "" {
		results = append(results, scheduleCheck("defaults.schedule", c.Defaults.Schedule))
	}
	for _, s := range c.Surfaces {
		if strings.TrimSpace(s.Schedule) != "" {
			results = append(results, scheduleCheck(fmt.Sprintf("Surface %s schedule", surfaceLabel(s)), s.Schedule))
		}
		if len(s.Blackout) > 0 {
			name := fmt.Sprintf("Surface %s blackout", surfaceLabel(s))
			if ws, err := model.ParseBlackout(s.Blackout); err != nil {
				results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
			} else {
				results = append(results, CheckResult{Name: name, Status: "PASS",
					Message: fmt.Sprintf("no scheduled backup starts in %s UTC (%s a day)", blackoutList(ws), model.ShortDuration(model.BlackoutTotal(ws)))})
			}
		}
	}

	// 4. Surfaces check
	if len(c.Surfaces) == 0 {
		results = append(results, CheckResult{
			Name:    "Surfaces Defined",
			Status:  "WARN",
			Message: "no surfaces in the config, so the daemon backs up nothing",
			Fix:     "add one under surfaces: in the config (safegrd.dev/docs/config), or on an enrolled host use Add surface on its row in the console, then run 'safegrd claim'",
		})
	} else {
		ids := make([]string, 0)
		repeated := repeatedSurfaceIDs(c.Surfaces)
		for id := range repeated {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			results = append(results, CheckResult{
				Name:   "Surface IDs",
				Status: "FAIL",
				Message: fmt.Sprintf("%d surfaces use the id %q; their backups would mix, so the daemon backs up none of them. Give each surface its own id",
					repeated[id], id),
			})
		}
		for _, s := range c.Surfaces {
			switch strings.ToLower(s.Type) {
			case "postgres", "mysql", "mongodb", "sqlite":
				if s.DatabaseURL == "" && s.Credential == nil && c.DatabaseURL == "" {
					msg := "missing credential (from: safegrd, env, command or file) or database_url"
					if strings.EqualFold(s.Type, "sqlite") {
						msg = "missing database_url: give the file as database_url: sqlite:///path/to/app.db"
					}
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Surface %s (%s)", surfaceLabel(s), strings.ToLower(s.Type)),
						Status:  "FAIL",
						Message: msg,
					})
				} else {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Surface %s (%s)", surfaceLabel(s), strings.ToLower(s.Type)),
						Status:  "PASS",
						Message: "configured",
					})
				}
			case "files":
				if len(s.Roots) == 0 {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Surface %s (files)", surfaceLabel(s)),
						Status:  "FAIL",
						Message: "missing roots directory list",
					})
				} else {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Surface %s (files)", surfaceLabel(s)),
						Status:  "PASS",
						Message: fmt.Sprintf("%d root path(s) specified", len(s.Roots)),
					})
				}
			case "laravel":
				name := fmt.Sprintf("Surface %s (laravel)", surfaceLabel(s))
				root, err := laravelSurfaceRoot(&s)
				var app *dump.LaravelApp
				if err == nil {
					app, err = dump.DiscoverLaravel(root)
				}
				// A surface with a database of its own does not need the .env's.
				if err == nil && s.DatabaseURL == "" && s.Credential == nil {
					_, _, err = app.Database()
				}
				switch {
				case err != nil:
					results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
				case app.AppKeyProblem != "":
					results = append(results, CheckResult{Name: name, Status: "WARN", Message: app.AppKeyProblem + "; the drill fails until it is set"})
				default:
					results = append(results, CheckResult{Name: name, Status: "PASS", Message: laravelDoctorLine(&s, app)})
				}
			case "email":
				if s.Username == "" {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Surface %s (email)", surfaceLabel(s)),
						Status:  "FAIL",
						Message: "missing username/mailbox address",
					})
				} else {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Surface %s (email)", surfaceLabel(s)),
						Status:  "PASS",
						Message: fmt.Sprintf("configured for %s", s.Username),
					})
				}
			default:
				results = append(results, CheckResult{
					Name:    fmt.Sprintf("Surface %s", surfaceLabel(s)),
					Status:  "FAIL",
					Message: fmt.Sprintf("unknown surface type: %s", s.Type),
				})
			}
		}
	}

	return results
}

// blackoutList is a surface's windows as the CLI prints them.
func blackoutList(ws []model.BlackoutWindow) string {
	texts := make([]string, len(ws))
	for i, w := range ws {
		texts[i] = w.Text
	}
	return strings.Join(texts, ", ")
}

func scheduleCheck(name, schedule string) CheckResult {
	d, err := model.ParseSchedule(schedule)
	if err != nil {
		return CheckResult{Name: name, Status: "FAIL", Message: err.Error()}
	}
	return CheckResult{Name: name, Status: "PASS", Message: fmt.Sprintf("%q runs every %s", schedule, model.ShortDuration(d))}
}

func runDoctorChecks(path string, c *config.CLIConfig) []CheckResult {
	results := runValidationChecks(path, c)
	// A refused file leaves c at its defaults, and the checks below act on c:
	// the storage check created ./safegrd-storage in whatever directory doctor
	// ran from. runValidationChecks has already said why it stopped.
	if cfgLoadErr != nil {
		return results
	}
	results = append(results, credentialProvenanceCheck(c)...)
	results = append(results, surfaceCredentialChecks(c)...)
	results = append(results, surfaceConnectionChecks(c)...)
	results = append(results, surfaceRoleChecks(c, nil)...)
	results = append(results, pgDumpChecks(c)...)
	results = append(results, walStreamChecks(c)...)
	results = append(results, surfaceDrillCheckChecks(c)...)

	// 1. Private Key Decryption check
	resolvedKey := c.Encryption.PrivateKey
	var keyLoadErr error
	if resolvedKey == "" && c.Encryption.KeyPath != "" {
		if k, err := crypto.LoadPrivateKey(c.Encryption.KeyPath); err == nil {
			resolvedKey = k
		} else {
			keyLoadErr = err
		}
	}
	if resolvedKey == "" {
		resolvedKey = os.Getenv("SAFEGRD_PRIVATE_KEY")
	}

	_, keyFileErr := os.Stat(c.Encryption.KeyPath)
	if resolvedKey == "" && c.Encryption.KeyPath != "" && os.IsNotExist(keyFileErr) {
		// The config names a key and the file is gone: nothing taken by
		// this host can be restored or drilled here, and backups go on
		// encrypting to a key nobody may still have. Passing doctor over
		// that was the wrong answer.
		results = append(results, CheckResult{
			Name:   "Decryption Private Key",
			Status: "FAIL",
			Message: fmt.Sprintf("%s is missing, so this host cannot restore or drill its backups. "+
				"Put the key file back from your copy", c.Encryption.KeyPath),
		})
	} else if resolvedKey == "" && keyLoadErr != nil {
		results = append(results, CheckResult{
			Name:    "Decryption Private Key",
			Status:  "FAIL",
			Message: fmt.Sprintf("configured private key is invalid Age format (%v)", keyLoadErr),
			Fix:     "replace " + c.Encryption.KeyPath + " from your copy, or set SAFEGRD_PRIVATE_KEY to the key",
		})
	} else if resolvedKey == "" {
		fix := "set encryption.key_path to the key file, or SAFEGRD_PRIVATE_KEY to the key"
		if c.Encryption.KeyPath != "" {
			fix = "put the key file at " + c.Encryption.KeyPath + ", or set SAFEGRD_PRIVATE_KEY to the key"
		}
		results = append(results, CheckResult{
			Name:    "Decryption Private Key",
			Status:  "WARN",
			Message: "no private key on this host, so it cannot restore or drill its backups",
			Fix:     fix,
		})
	} else if strings.HasPrefix(resolvedKey, "AGE-SECRET-KEY-1") {
		results = append(results, CheckResult{
			Name:    "Decryption Private Key",
			Status:  "PASS",
			Message: "valid Age private identity key present",
		})
	} else {
		results = append(results, CheckResult{
			Name:    "Decryption Private Key",
			Status:  "FAIL",
			Message: "configured private key is invalid Age format",
		})
	}

	// 2. Storage Sink Writability & Object Lock check. The project's bucket
	// is asked for by three checks; the memo asks the remote server once.
	ctx, cancel := context.WithTimeout(withNodeMemo(context.Background()), 10*time.Second)
	defer cancel()

	// Checked the way a backup uses it: the project's bucket when the remote
	// server has one, and hosted storage with a lease.
	stCfg := c.Storage
	if err := routeProjectSink(ctx, c, &stCfg, false, false); err != nil {
		results = append(results, CheckResult{Name: "Storage Origin", Status: "FAIL", Message: err.Error()})
	}
	applyHeldSinkKey(ctx, c, &stCfg)
	if len(c.Copies) > 0 {
		if server := projectCopies(ctx, c, stCfg); len(server) > 0 {
			var mine, theirs []string
			for _, cp := range c.Copies {
				mine = append(mine, cp.Name)
			}
			for _, rc := range server {
				theirs = append(theirs, rc.name+" ("+rc.cfg.Bucket+")")
			}
			results = append(results, CheckResult{Name: "Copies", Status: "WARN", Message: fmt.Sprintf(
				"the project's buckets %s replace copies: in this config (%s), which are not written. Remove copies: here, or the buckets under More buckets in the console",
				strings.Join(theirs, ", "), strings.Join(mine, ", "))})
		}
	}
	if stCfg.Type == config.StorageTypeHosted {
		probe := *c
		if l, err := resolveHostedStorage(ctx, &probe, &stCfg, false); err != nil {
			results = append(results, CheckResult{Name: "Hosted Storage", Status: "FAIL", Message: err.Error()})
		} else {
			status := "PASS"
			if l.QuotaBytes > 0 && l.UsedBytes*5 >= l.QuotaBytes*4 {
				status = "WARN"
			}
			msg := fmt.Sprintf("%s of %s locked in SafeGrd hosted storage (compliance mode)",
				formatStorageBytes(l.UsedBytes), formatStorageBytes(l.QuotaBytes))
			if l.LockDays > 0 {
				first := "day"
				if l.LockDays > 1 {
					first = fmt.Sprintf("%d days", l.LockDays)
				}
				msg = fmt.Sprintf("%s of %s held in SafeGrd hosted storage; each backup is locked (compliance mode) for its first %s",
					formatStorageBytes(l.UsedBytes), formatStorageBytes(l.QuotaBytes), first)
			}
			results = append(results, CheckResult{Name: "Hosted Storage", Status: status, Message: msg})
		}
	}

	stProvider, err := openStorage(ctx, c, stCfg)
	if err != nil {
		results = append(results, CheckResult{
			Name:    "Storage Provider Init",
			Status:  "FAIL",
			Message: fmt.Sprintf("failed to init storage: %v", err),
		})
	} else {
		results = append(results, CheckResult{
			Name:    "Storage Provider Init",
			Status:  "PASS",
			Message: fmt.Sprintf("initialized %s backend", stProvider.Type()),
		})
		// Read, not only opened: a key that can write but not list, or a
		// prefix that holds nothing this host took, shows here. Incremental
		// runs live in repositories beside the single-archive snapshots and
		// are the default format, so both are counted.
		// The repositories are counted from their listings, with a
		// deadline of their own: reading every snapshot's sidecar of the
		// organization spent the 10 seconds every later check shared.
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
		snaps, err := stProvider.ListSnapshots(rctx)
		var inRepos int
		if err == nil {
			inRepos, err = repoSnapshotCount(rctx, stCfg)
		}
		rcancel()
		if err != nil {
			results = append(results, CheckResult{Name: "Storage Read", Status: "FAIL",
				Message: fmt.Sprintf("could not list snapshots in %s storage: %v", stCfg.Type, err)})
		} else {
			n := len(snaps) + inRepos
			results = append(results, CheckResult{Name: "Storage Read", Status: "PASS",
				Message: fmt.Sprintf("%s storage readable, %d %s", stCfg.Type, n, pluralWord(int64(n), "snapshot", "snapshots"))})
		}

		// The check its heading always promised: whether the bucket locks.
		// Under worm_mode NONE the answer is known and chosen, so it is
		// reported rather than failed.
		if locker, ok := stProvider.(interface {
			VerifyBucketObjectLock(ctx context.Context) error
		}); ok {
			mode, _ := stCfg.ResolveWORMMode()
			switch err := locker.VerifyBucketObjectLock(ctx); {
			case mode == config.WORMModeNone:
				results = append(results, CheckResult{Name: "Object Lock", Status: "WARN",
					Message: "worm_mode is NONE: snapshots in this bucket can be deleted by anyone with delete permission"})
			case err != nil:
				results = append(results, CheckResult{Name: "Object Lock", Status: "FAIL",
					Message: fmt.Sprintf("bucket %s cannot be confirmed to lock: %v. %s", stCfg.Bucket, err, objectLockAdvice(err))})
			default:
				results = append(results, CheckResult{Name: "Object Lock", Status: "PASS",
					Message: fmt.Sprintf("enabled on bucket %s", stCfg.Bucket)})
			}
		}
		if c.Storage.Type == config.StorageTypeLocal {
			testDir := c.Storage.LocalPath
			if err := os.MkdirAll(testDir, 0700); err != nil {
				results = append(results, CheckResult{
					Name:    "Local Storage Writability",
					Status:  "FAIL",
					Message: fmt.Sprintf("cannot create local storage dir: %v", err),
				})
			} else {
				testFile := filepath.Join(testDir, ".writetest")
				if err := os.WriteFile(testFile, []byte("ok"), 0600); err != nil {
					results = append(results, CheckResult{
						Name:    "Local Storage Writability",
						Status:  "FAIL",
						Message: fmt.Sprintf("cannot write to storage dir: %v", err),
					})
				} else {
					_ = os.Remove(testFile)
					results = append(results, CheckResult{
						Name:    "Local Storage Writability",
						Status:  "PASS",
						Message: "writable",
					})
				}
			}
		}
	}

	// 3. Remote Server Reachability & Clock Skew. A standalone host reports
	// to nothing, so nothing is contacted. An enrolled host that cannot reach
	// its server still backs up, but nothing it does is recorded: a failure.
	serverURL := resolveServerURLFor(c)
	var resp *http.Response
	if c.ServerToken != "" {
		probe := &http.Client{Timeout: 10 * time.Second}
		resp, err = probe.Get(serverURL + "/health")
		if err != nil {
			resp, err = probe.Get(serverURL + "/api/v1/plans")
		}
	}
	if c.ServerToken == "" {
		results = append(results, CheckResult{
			Name:    "Remote Server Reachability",
			Status:  "PASS",
			Message: "standalone: no server.token, so this host reports to no server",
			Fix:     "run 'safegrd enroll' to report to the console",
		})
	} else if err != nil {
		results = append(results, CheckResult{
			Name:    "Remote Server Reachability",
			Status:  "FAIL",
			Message: fmt.Sprintf("cannot reach %s: %v. Backups still run; the console hears of none of them", serverURL, err),
			Fix:     "check this host's network and server.url",
		})
	} else {
		defer resp.Body.Close()
		results = append(results, CheckResult{
			Name:    "Remote Server Reachability",
			Status:  "PASS",
			Message: fmt.Sprintf("connected to %s (HTTP %d)", serverURL, resp.StatusCode),
		})

		// Clock skew check
		if dateStr := resp.Header.Get("Date"); dateStr != "" {
			if srvTime, err := http.ParseTime(dateStr); err == nil {
				skew := time.Since(srvTime)
				if math.Abs(skew.Seconds()) > 30 {
					results = append(results, CheckResult{
						Name:    "Host Clock Skew",
						Status:  "WARN",
						Message: fmt.Sprintf("clock is skewed by %.1fs compared to remote server", skew.Seconds()),
					})
				} else {
					results = append(results, CheckResult{
						Name:    "Host Clock Skew",
						Status:  "PASS",
						Message: fmt.Sprintf("in sync (skew %.2fs)", skew.Seconds()),
					})
				}
			}
		}
	}

	// Custody is a fact about a key. A host that has none and is not
	// enrolled has nothing to state it of.
	if hostIsEnrolled(c) || c.Encryption.PublicKey != "" {
		nctx, ncancel := context.WithTimeout(context.Background(), 10*time.Second)
		results = append(results, nodeRecordChecks(nctx, c)...)
		ncancel()
	}

	// 4. Surface Target Reachability
	for _, s := range c.Surfaces {
		if strings.ToLower(s.Type) == "files" {
			for _, root := range s.Roots {
				if _, _, isBucket := dump.ParseObjectStoreRoot(root); isBucket {
					// A bucket is reached when the backup runs; there is no
					// path on this host to stat.
					continue
				}
				if fi, err := os.Stat(root); err != nil {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Files Target (%s)", root),
						Status:  "FAIL",
						Message: fmt.Sprintf("path does not exist or cannot be accessed: %v", err),
					})
				} else if !fi.IsDir() {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Files Target (%s)", root),
						Status:  "FAIL",
						Message: "target path is not a directory",
					})
				} else {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("Files Target (%s)", root),
						Status:  "PASS",
						Message: "accessible",
					})
				}
			}
		}
	}

	return results
}

func printAndEvaluateResults(title string, results []CheckResult, jsonOut bool) error {
	var hasFailure bool
	for _, r := range results {
		if r.Status == "FAIL" {
			hasFailure = true
			break
		}
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"title":   title,
			"status":  map[bool]string{true: "FAIL", false: "PASS"}[hasFailure],
			"results": results,
		})
		if hasFailure {
			return fmt.Errorf("one or more critical checks failed")
		}
		return nil
	}

	fmt.Printf("%s\n\n", title)
	failed := 0
	for _, r := range results {
		if r.Status == "FAIL" {
			failed++
		}
		fmt.Printf("   [%-4s] %-30s : %s\n", r.Status, r.Name, r.Message)
		if r.Fix != "" && r.Status != "PASS" {
			fmt.Printf("          %-30s   Fix: %s\n", "", r.Fix)
		}
	}
	fmt.Println()

	if hasFailure {
		return fmt.Errorf("%d critical %s failed", failed, pluralWord(int64(failed), "check", "checks"))
	}
	fmt.Println("All critical checks passed.")
	return nil
}

// credentialProvenanceCheck reports where each credential would resolve from
// if a backup ran right now.
//
// "It works on this host" and "it will work on a fresh host" are different
// claims, and nothing else distinguishes them: a backup succeeds identically
// whether the database URL came from the config file or from the remote server,
// so an operator moving a node has no way to know what they need to carry with
// it. This answers that without printing secrets, showing where each one
// came from.
//
// It runs the same resolution the backup path runs, against a copy, so it
// cannot report a source that a real run would not use.
func credentialProvenanceCheck(c *config.CLIConfig) []CheckResult {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	probe := *c
	storageCfg := probe.Storage
	src := resolveRuntimeCredentials(ctx, &probe, &storageCfg, false)

	status := func(source string) string {
		if source == "not configured" {
			return "WARN"
		}
		return "PASS"
	}
	fix := func(source, how string) string {
		if source == "not configured" {
			return how
		}
		return ""
	}

	out := []CheckResult{
		{Name: "Encryption Recipient Source", Status: status(src.PublicKey), Message: src.PublicKey,
			Fix: fix(src.PublicKey, "run 'safegrd init', or set encryption.public_key or SAFEGRD_PUBLIC_KEY")},
	}
	// A host that lists surfaces names each one's credential on its own
	// line; the top-level database_url is the single-database form, and a
	// warning that it is unset is about nothing this host uses.
	if len(c.Surfaces) == 0 || c.DatabaseURL != "" {
		out = append([]CheckResult{{Name: "Database Credential Source", Status: status(src.DatabaseURL), Message: src.DatabaseURL,
			Fix: fix(src.DatabaseURL, "add the database under surfaces: in the config, with its URL read from the environment (safegrd.dev/docs/config), or set SAFEGRD_DATABASE_URL")}}, out...)
	}
	switch {
	case src.CAErr != nil:
		out = append(out, CheckResult{Name: "Database CA Certificate", Status: "FAIL", Message: src.CAErr.Error()})
	case src.CAFile != "":
		out = append(out, CheckResult{Name: "Database CA Certificate", Status: "PASS", Message: "set on the remote server, written to " + src.CAFile})
	}
	// Local WORM storage has no credential to have a source, so reporting one
	// missing would be a warning about something that is not wrong.
	if storageCfg.Type == config.StorageTypeS3 {
		out = append(out, CheckResult{
			Name: "Sink Credential Source", Status: status(src.SinkSecret), Message: src.SinkSecret,
		})
	}
	return out
}

// unusedAlertBlock explains, when this config has an alert: block, that the
// CLI sends no alerts. It is not a key any more, so it is found among the
// unknown ones.
func unusedAlertBlock(c *config.CLIConfig) string {
	if !hasUnknownKey(c, "alert") {
		return ""
	}
	return "alert: webhooks in this file are not used; the remote server sends alerts: " +
		"set the Slack, Discord or plain webhook in the console under Settings > Alerts " +
		"(safegrd.dev/docs/alerts)"
}

// hasUnknownKey reports whether the file has key at its top level.
func hasUnknownKey(c *config.CLIConfig, key string) bool {
	for _, k := range c.UnknownKeys {
		if strings.HasSuffix(k, ": "+key) {
			return true
		}
	}
	return false
}

// surfaceCredentialChecks resolves each surface's secret the way the daemon
// will, so a credential.run that is not signed in, or a credential.name that
// names an unset variable, is found at the terminal rather than at 3am by a
// daemon. Only doctor runs these: `config validate` stays free of side effects.
func surfaceCredentialChecks(c *config.CLIConfig) []CheckResult {
	var results []CheckResult
	// A credential the remote server holds is fetched for the surface's own
	// node. The daemon registers the surface on its first pass; on a host
	// that has not run it yet doctor registers it the same way, so the
	// credential can be fetched and checked before the first backup, and
	// the daemon reuses the id.
	var daemonState *DaemonState
	statePath := filepath.Join(resolveStateDir("", c), "daemon_state.json")
	registered := map[string]bool{}
	stateChanged := false
	for i := range c.Surfaces {
		s := &c.Surfaces[i]
		name := fmt.Sprintf("Surface %s credentials", surfaceLabel(*s))
		if s.FromSafeGrd() {
			if daemonState == nil {
				daemonState = loadDaemonState(statePath)
			}
			st := daemonState.Surfaces[s.ID]
			if st == nil {
				st = &SurfaceState{SurfaceID: s.ID, SurfaceType: strings.ToLower(s.Type)}
			}
			nodeID := st.ServerNodeID
			if nodeID == "" && canReport(c) && c.NodeID != "" {
				rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
				nodeID = surfaceNodeID(rctx, c, s, st, registered)
				rcancel()
				if st.ServerNodeID != "" {
					daemonState.Surfaces[s.ID] = st
					stateChanged = true
				}
			}
			if nodeID == "" || nodeID == s.ID {
				msg := "held by the remote server, and this host is not enrolled: enroll it, then run doctor again"
				if canReport(c) && c.NodeID != "" {
					msg = "held by the remote server, and the surface could not be registered with it (see the warning above)"
				}
				results = append(results, CheckResult{Name: name, Status: "WARN", Message: msg})
				continue
			}
			fctx, fcancel := context.WithTimeout(context.Background(), credentialCommandTimeout)
			fetchHeldSurfaceSecret(fctx, c, nodeID, s)
			fcancel()
		}
		ctx, cancel := context.WithTimeout(context.Background(), credentialCommandTimeout)
		var secret string
		var err error
		switch strings.ToLower(s.Type) {
		case "postgres", "mysql", "mongodb", "sqlite":
			secret, err = resolveSurfaceDatabaseURL(ctx, c, s)
		case "email":
			secret, err = surfaceEmailPassword(ctx, s)
		default:
			cancel()
			continue
		}
		cancel()
		switch {
		case err != nil:
			results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
		case secret == "":
			results = append(results, CheckResult{Name: name, Status: "FAIL", Message: "resolve to nothing: add a credential block (from: safegrd, env, command or file)"})
		default:
			source := "config"
			switch s.CredentialFrom() {
			case config.CredentialFromSafeGrd:
				source = "the remote server, which holds it"
			case config.CredentialFromEnv:
				source = "the environment variable " + s.Credential.Name
			case config.CredentialFromCommand:
				source = "credential.run"
			case config.CredentialFromFile:
				source = "the file " + s.Credential.Path
			}
			results = append(results, CheckResult{Name: name, Status: "PASS", Message: "resolve (from " + source + ")"})
		}
	}
	if stateChanged {
		if err := saveDaemonState(statePath, daemonState); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not save the daemon state at %s: %v\n", statePath, err)
		}
	}
	return results
}

// surfaceConnectionChecks opens every surface the way its backup will: a
// database with the connection string that resolves for it, a mailbox with
// its password over TLS, a files surface by its roots (checked with the
// config). The server's own words are the message when it refuses.
func surfaceConnectionChecks(c *config.CLIConfig) []CheckResult {
	var results []CheckResult
	for i := range c.Surfaces {
		s := &c.Surfaces[i]
		name := fmt.Sprintf("Surface %s connection", surfaceLabel(*s))
		ctx, cancel := context.WithTimeout(context.Background(), credentialCommandTimeout)
		switch strings.ToLower(s.Type) {
		case "laravel":
			u := ""
			if s.DatabaseURL != "" || s.Credential != nil {
				var err error
				if u, err = resolveSurfaceDatabaseURL(ctx, c, s); err != nil {
					results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
					cancel()
					continue
				}
			} else if root, err := laravelSurfaceRoot(s); err == nil {
				if app, err := dump.DiscoverLaravel(root); err == nil {
					u = app.DatabaseURL
				}
			}
			if u == "" {
				// The config check above has said why.
				cancel()
				continue
			}
			if err := dump.PingDatabase(ctx, u, nil); err != nil {
				results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
			} else {
				results = append(results, CheckResult{Name: name, Status: "PASS", Message: "opened " + databaseTargetWords(u)})
			}
		case "postgres", "mysql", "mongodb", "sqlite":
			u, err := resolveSurfaceDatabaseURL(ctx, c, s)
			if err != nil || u == "" {
				// The credentials check above has said why.
				cancel()
				continue
			}
			if err := dump.PingDatabase(ctx, u, nil); err != nil {
				results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
			} else {
				results = append(results, CheckResult{Name: name, Status: "PASS", Message: "opened " + databaseTargetWords(u)})
			}
		case "email":
			host, port := s.Host, s.Port
			if host == "" {
				host = "imap.gmail.com"
			}
			if port == 0 {
				port = 993
			}
			pass, err := surfaceEmailPassword(ctx, s)
			if err != nil || pass == "" || s.Username == "" {
				cancel()
				continue
			}
			tlsCfg, err := emailTLSConfig(host, emailCAFileFor(s))
			if err != nil {
				results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
				cancel()
				continue
			}
			client := dump.NewStandardIMAPClient(dump.EmailCollectorConfig{Host: host, Port: port, Username: s.Username, Password: pass, TLSConfig: tlsCfg})
			if err := client.Connect(ctx); err != nil {
				results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error()})
			} else {
				_ = client.Close()
				results = append(results, CheckResult{Name: name, Status: "PASS", Message: fmt.Sprintf("logged in to %s:%d as %s", host, port, s.Username)})
			}
		}
		cancel()
	}
	return results
}

// databaseTargetWords is the host and database a connection string names,
// for a message; never its user or password.
func databaseTargetWords(raw string) string {
	if dump.IsSQLiteURL(raw) {
		return "the SQLite database"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the database"
	}
	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		return db + " on " + u.Host
	}
	return u.Host
}

// reportDoctorChecks sends the results to the remote server under this
// host's token, so the console shows the host as checked. A host that is not
// enrolled has nothing to report to. A report that fails does not change the
// exit code, but it is said: the console will not show the host as checked.
func reportDoctorChecks(c *config.CLIConfig, results []CheckResult, jsonOut bool) {
	if !canReport(c) || c.NodeID == "" || len(results) == 0 {
		return
	}
	rep := model.HostCheckReport{CLIVersion: Version, Results: make([]model.HostCheckResult, 0, len(results))}
	for _, r := range results {
		rep.Results = append(rep.Results, model.HostCheckResult{Name: r.Name, Status: r.Status, Message: r.Message})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := postJSON(ctx, c, "/api/v1/nodes/"+url.PathEscape(c.NodeID)+"/checks", rep, nil); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not report these checks to %s: %v\n"+
			"   The console will not show this host as checked.\n", c.ServerURL, err)
		return
	}
	if !jsonOut {
		fmt.Printf("Reported to %s: the console shows this host as checked.\n", c.ServerURL)
	}
}

// ignoredConfigKeys names each key this config sets that the daemon accepts and
// does not yet act on. The config reference says so too, but a person who set
// one believes it does something, and only a message at the moment it matters
// corrects that.
func ignoredConfigKeys(c *config.CLIConfig) []string {
	var out []string
	add := func(set bool, key, what string) {
		if set {
			out = append(out, key+" is not acted on: "+what)
		}
	}
	add(c.Defaults.Timezone != "" && !strings.EqualFold(c.Defaults.Timezone, "UTC"), "defaults.timezone",
		"times of day and cron lines are read in UTC, or in the host's time zone on a surface with clock: local")
	return out
}

// pgDumpChecks finds, for every Postgres database this host backs up, a
// pg_dump that can capture its schema. Without one the backup still
// runs, but the snapshot restores without foreign keys, views, triggers or
// enum types and its drill fails, so doctor fails first.
func pgDumpChecks(c *config.CLIConfig) []CheckResult {
	urls := map[string]string{}
	if c.DatabaseURL != "" {
		urls["database_url"] = c.DatabaseURL
	}
	for i := range c.Surfaces {
		s := &c.Surfaces[i]
		if !model.SurfaceType(strings.ToLower(s.Type)).IsDatabase() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), credentialCommandTimeout)
		u, err := resolveSurfaceDatabaseURL(ctx, c, s)
		cancel()
		if err == nil && u != "" {
			urls["surface "+s.ID] = u
		}
	}
	var results []CheckResult
	for name, u := range urls {
		if r, err := resolveConfigSecret("database_url", u); err == nil && r != "" && (strings.HasPrefix(u, "env:") || strings.HasPrefix(u, "file:")) {
			u = r
		}
		if ca := dbca.CAFileOf(u); ca != "" {
			if n, err := dbca.CheckFile(ca); err != nil {
				results = append(results, CheckResult{Name: "TLS to " + name, Status: "FAIL", Message: "the CA certificate " + ca + " could not be read: " + err.Error()})
			} else {
				results = append(results, CheckResult{Name: "TLS to " + name, Status: "PASS", Message: fmt.Sprintf("the server's certificate is checked against %s (%d certificates)", ca, n)})
			}
		} else if w := databaseTLSWarning(u); w != "" {
			results = append(results, CheckResult{Name: "TLS to " + name, Status: "WARN", Message: strings.TrimPrefix(w, "its connection URL ")})
		}
		if dump.IsSQLiteURL(u) {
			results = append(results, sqliteCheck(name, u))
			continue
		}
		if dump.IsMySQLURL(u) {
			results = append(results, mysqlToolCheck(name, u))
			continue
		}
		if dump.IsMongoURL(u) {
			check := CheckResult{Name: "mongodump for " + name}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			dumpTool, restoreTool, server, err := dump.MongoToolsFor(ctx, u)
			cancel()
			if err != nil {
				check.Status, check.Message = "FAIL", err.Error()
			} else {
				check.Status, check.Message = "PASS", fmt.Sprintf("%s and %s for the MongoDB %s server", dumpTool, restoreTool, server)
			}
			results = append(results, check)
			continue
		}
		check := CheckResult{Name: "pg_dump for " + name}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		major := 0
		if conn, err := pgx.Connect(ctx, u); err == nil {
			var num int
			if conn.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&num) == nil {
				major = num / 10000
			}
			_ = conn.Close(ctx)
		}
		pd, err := dump.FindPgDump(ctx, major)
		cancel()
		switch {
		case err != nil:
			check.Status, check.Message = "FAIL", err.Error()
		case major == 0:
			check.Status = "WARN"
			check.Message = fmt.Sprintf("found pg_dump %s (%s), but could not reach the server to check it is new enough", pd.Version, pd.Path)
		default:
			check.Status = "PASS"
			check.Message = fmt.Sprintf("pg_dump %s (%s) can dump this PostgreSQL %d server", pd.Version, pd.Path, major)
		}
		results = append(results, check)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	return results
}

// mysqlToolCheck finds the dump tool and client a MySQL surface needs.
func mysqlToolCheck(name, databaseURL string) CheckResult {
	check := CheckResult{Name: "mysqldump for " + name}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dumpTool, client, server, err := dump.MySQLToolsFor(ctx, databaseURL)
	switch {
	case err != nil:
		check.Status, check.Message = "FAIL", err.Error()
	default:
		check.Status = "PASS"
		check.Message = fmt.Sprintf("%s and %s for the %s server", dumpTool, client, server)
	}
	return check
}

// sqliteCheck opens a SQLite surface read-only, the way a backup does, and
// says whether writers will wait while it is copied.
func sqliteCheck(name, databaseURL string) CheckResult {
	check := CheckResult{Name: "SQLite database for " + name}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := dump.PingSQLite(ctx, databaseURL); err != nil {
		check.Status, check.Message = "FAIL", err.Error()
		return check
	}
	mode, err := dump.SQLiteJournalMode(ctx, databaseURL)
	switch {
	case err != nil:
		check.Status, check.Message = "WARN", "opened, but its journal mode could not be read: "+err.Error()
	case !strings.EqualFold(mode, "wal"):
		check.Status, check.Message = "WARN", fmt.Sprintf("readable; journal mode %s, so writers wait while a backup reads it. "+
			"PRAGMA journal_mode=WAL lets them carry on", mode)
	default:
		check.Status, check.Message = "PASS", "readable, WAL mode: backups copy it without blocking writers"
	}
	return check
}

// surfaceLabel is how a surface is named to a person: its name, and its id
// beside it when the two differ. A host's own database surface was called by
// its node id here, by its repository id in backup and "The database" in the
// warnings; its name is the one thing all three can say.
func surfaceLabel(s config.SurfaceConfig) string {
	switch {
	case s.Name == "" || s.Name == s.ID:
		return s.ID
	case s.ID == "":
		return s.Name
	}
	return s.Name + " (" + s.ID + ")"
}

// surfaceDrillCheckChecks reads each surface's drill.checks the way a drill
// would, so a check with no expect or a typo in an operator is found here and
// not at the next drill, where it fails the drill.
func surfaceDrillCheckChecks(c *config.CLIConfig) []CheckResult {
	var results []CheckResult
	for _, s := range c.Surfaces {
		if s.Drill == nil || len(s.Drill.Checks) == 0 {
			continue
		}
		name := fmt.Sprintf("Surface %s drill checks", s.ID)
		if err := model.ValidateDrillChecks(s.Drill.Checks); err != nil {
			results = append(results, CheckResult{Name: name, Status: "FAIL", Message: err.Error(),
				Fix: "Edit drill.checks in the config: each check has a name and either sql and expect, or command"})
			continue
		}
		results = append(results, CheckResult{Name: name, Status: "PASS",
			Message: fmt.Sprintf("%d checks, run after each drill that restores into a sandbox database", len(s.Drill.Checks))})
	}
	return results
}

// laravelDoctorLine names the Laravel version and where the backup's
// connection comes from.
func laravelDoctorLine(s *config.SurfaceConfig, app *dump.LaravelApp) string {
	from := "read from " + filepath.Join(app.Root, dump.LaravelEnvFile)
	conn := app.Connection
	if s.DatabaseURL != "" || s.Credential != nil {
		from = "from the surface's own database_url"
		if strings.HasPrefix(s.DatabaseURL, "env:") {
			from = "from " + strings.TrimPrefix(s.DatabaseURL, "env:")
		}
		if u, err := resolveConfigSecret("database_url", s.DatabaseURL); err == nil && u != "" {
			conn = dump.LaravelConnectionOfURL(u)
		}
	}
	return fmt.Sprintf("Laravel %s on %s, %s", orUnknown(app.LaravelVersion), orUnknown(conn), from)
}
