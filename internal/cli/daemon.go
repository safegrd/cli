package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/safegrd/cli/pkg/config"
	"github.com/safegrd/cli/pkg/crypto"
	"github.com/safegrd/cli/pkg/diskspace"
	"github.com/safegrd/cli/pkg/dump"
	"github.com/safegrd/cli/pkg/model"
	"github.com/safegrd/cli/pkg/repo/policy"
	"github.com/safegrd/cli/pkg/runner"
	"github.com/spf13/cobra"
)

// SurfaceState tracks execution and schedule status per surface.
type SurfaceState struct {
	SurfaceID      string    `json:"surface_id"`
	SurfaceType    string    `json:"surface_type"`
	LastAttempt    time.Time `json:"last_attempt,omitempty"`
	LastSuccess    time.Time `json:"last_success,omitempty"`
	LastSnapshotID string    `json:"last_snapshot_id,omitempty"`
	// LastDurationMs and LastSizeBytes are the last successful backup's
	// time and encrypted size, for the metrics endpoint.
	LastDurationMs int64 `json:"last_duration_ms,omitempty"`
	LastSizeBytes  int64 `json:"last_size_bytes,omitempty"`
	// LastUnchanged is when a run last found nothing changed and wrote no
	// backup (skip_if_unchanged).
	LastUnchanged time.Time `json:"last_unchanged,omitempty"`
	// LastChecked is when a watched surface last found no new backup, and
	// Watched the backup its last check read. A check counts as a run for
	// the schedule and is never reported as "unchanged".
	LastChecked         time.Time      `json:"last_checked,omitempty"`
	Watched             *watchedBackup `json:"watched,omitempty"`
	ConsecutiveFailures int            `json:"consecutive_failures"`
	NextDue             time.Time      `json:"next_due,omitempty"`
	LastError           string         `json:"last_error,omitempty"`
	// BackupReason is why the last backup failed, or what went wrong after
	// one that was taken. LastError is the same in words.
	BackupReason model.BackupReason `json:"backup_reason,omitempty"`
	// Retired is the remote server's word that this surface was retired in
	// the console. It is not backed up while the config still names it.
	Retired string `json:"retired,omitempty"`
	// notRecorded is why the remote server does not have the last backup's
	// record, for this run only. A backup that succeeded but was never
	// recorded is still reported as an error, because the console shows no
	// backup for it.
	notRecorded string
	// backupRunning is set for the heartbeat sent just before this
	// surface's backup starts, and for nothing else.
	backupRunning bool
	// probe is this tick's probe, sent on the heartbeat. Memory only.
	probe probeResult
	// newEpoch and rescan are `backup --surface --new-epoch/--rescan` for a
	// repository surface's next run. Memory only, like notRecorded.
	newEpoch, rescan bool
	// Unsent holds the records of backups the remote server could not be
	// reached for, to send once it answers (unsent.go).
	Unsent []UnsentRecord `json:"unsent,omitempty"`

	// The remote server's side. ServerNodeID is the child node
	// this surface reports as. LastBackupRequestID is the last console
	// "back up now" honoured, so a request is run once however many
	// heartbeats repeat it.
	ServerNodeID        string `json:"server_node_id,omitempty"`
	LastBackupRequestID string `json:"last_backup_request_id,omitempty"`
	// LastDrillRequestID is the last "drill now" this surface ran, so each
	// request is run once.
	LastDrillRequestID string `json:"last_drill_request_id,omitempty"`
	// LastRestoreRequestID is the last restore asked for in the console that
	// this surface started, so each runs once: its target is handed over once.
	LastRestoreRequestID string `json:"last_restore_request_id,omitempty"`
	// CopiesBehind are the surface's other buckets that lack snapshots its
	// own storage holds, and LastCopySync when the catch-up last ran.
	CopiesBehind []model.CopyBehind `json:"copies_behind,omitempty"`
	// CopiesIgnored names the config's copies of the surface that the
	// project's buckets replace, so the heartbeat says so.
	CopiesIgnored []string  `json:"copies_ignored,omitempty"`
	LastCopySync  time.Time `json:"last_copy_sync,omitempty"`
	// DrillRotation counts the drills of a surface with drill.source:
	// rotate, so each reads the next of its buckets.
	DrillRotation int `json:"drill_rotation,omitempty"`
	// HasCopies says the surface writes to other buckets, so the heartbeat
	// says whether they are caught up.
	HasCopies    bool `json:"has_copies,omitempty"`
	hasCopies    bool
	copiesWanted int
	copies       []resolvedCopy
	DrillStatus  model.DrillStatus `json:"drill_status,omitempty"`
	// DrillReason is why the last drill was not the one the plan includes,
	// or why it did not pass; DrillDetail is the same in this host's words.
	// Both travel on the heartbeat, so the console says it too.
	DrillReason         model.DrillReason `json:"drill_reason,omitempty"`
	DrillDetail         string            `json:"drill_detail,omitempty"`
	LastDrillAttempt    time.Time         `json:"last_drill_attempt,omitempty"`
	DrillFailures       int               `json:"drill_failures,omitempty"`
	LastDrillSnapshotID string            `json:"last_drill_snapshot_id,omitempty"`
	// DrillInFlight is saved before a drill starts and cleared when it ends.
	// Found set at the next start, the drill took the process down with it
	// (an out-of-memory kill, say) and counts as a failure. Otherwise a
	// supervisor restart would start the same drill straight away, forever,
	// and the surfaces after it would never reach their backups.
	DrillInFlight bool `json:"drill_in_flight,omitempty"`
	// SandboxKeptUntil is when the drill.sandbox_url database a failed drill
	// was kept in (drill.keep_failed_sandbox) is emptied again, by the next
	// drill after it; SandboxKeptRoles are the roles that drill created
	// there, dropped with it.
	SandboxKeptUntil time.Time `json:"sandbox_kept_until,omitempty"`
	SandboxKeptRoles []string  `json:"sandbox_kept_roles,omitempty"`
	// The day, week and month whose longer-lived backup has been taken
	// (gfs.go), as the three last_*_slot fields.
	gfsSlots

	// ConsoleSchedule and ConsoleRetentionDays are what the console last set
	// for this surface, in place of the config's. Kept here so a remote
	// server that cannot be reached for a while does not quietly put the
	// surface back on its config's schedule.
	ConsoleSchedule      string `json:"console_schedule,omitempty"`
	ConsoleRetentionDays int    `json:"console_retention_days,omitempty"`
	// ConsoleDrillChecks are the drill checks the console holds for this
	// surface, run beside the config's own. Kept for the same reason.
	ConsoleDrillChecks []model.DrillCheck `json:"console_drill_checks,omitempty"`
	// ConsolePaused is whether the console paused this surface's schedule,
	// until ConsolePausedUntil when that is set. Kept for the same reason:
	// a paused surface stays paused while the remote server cannot be
	// reached.
	ConsolePaused      bool       `json:"console_paused,omitempty"`
	ConsolePausedUntil *time.Time `json:"console_paused_until,omitempty"`

	// For a surface with a wal: block: when the daemon last took a base
	// backup and bundled the WAL, and when an attempt at either last failed,
	// so a failure is retried an hour later and not on every tick.
	WALLastBase       time.Time `json:"wal_last_base,omitempty"`
	WALLastBundle     time.Time `json:"wal_last_bundle,omitempty"`
	WALBaseFailedAt   time.Time `json:"wal_base_failed_at,omitempty"`
	WALBundleFailedAt time.Time `json:"wal_bundle_failed_at,omitempty"`
	// WALLastDrill is when the daemon last tried a point-in-time drill, and
	// WALCheckedAt when it last read the archive's window. WAL is what the
	// heartbeat tells the remote server about the archive.
	WALLastDrill time.Time        `json:"wal_last_drill,omitempty"`
	WALCheckedAt time.Time        `json:"wal_checked_at,omitempty"`
	WAL          *model.WALStatus `json:"wal,omitempty"`
}

// setDrill records how the last drill went. The three always change
// together, so a reason never outlives the status it explained.
func (st *SurfaceState) setDrill(status model.DrillStatus, reason model.DrillReason, detail string) {
	st.DrillStatus, st.DrillReason, st.DrillDetail = status, reason, detail
}

// DaemonState persists state across daemon ticks.
type DaemonState struct {
	DaemonID  string                   `json:"daemon_id"`
	UpdatedAt time.Time                `json:"updated_at"`
	Surfaces  map[string]*SurfaceState `json:"surfaces"`
	// LastPrune is when the daemon last pruned the bucket
	// (storage.expire_after_lock).
	LastPrune time.Time `json:"last_prune,omitempty"`
	// LastExport is when daemon.export_to last copied every snapshot,
	// LastExportTry when it last ran, and LastExportError why that run
	// failed, when it did.
	LastExport      time.Time `json:"last_export,omitempty"`
	LastExportTry   time.Time `json:"last_export_try,omitempty"`
	LastExportError string    `json:"last_export_error,omitempty"`
}

// LockInfo records in-flight execution to prevent concurrent runs.
type LockInfo struct {
	PID        int       `json:"pid"`
	StartTime  time.Time `json:"start_time"`
	SnapshotID string    `json:"snapshot_id"`
	SurfaceID  string    `json:"surface_id"`
}

func newDaemonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run and manage the background backup daemon",
		Long: `The daemon runs as a background service. It backs up every configured surface
(databases, directories, IMAP mailboxes) on its schedule, encrypted and locked, and runs
Fire Drills when the remote server asks for them.`,
	}

	cmd.AddCommand(newDaemonRunCmd())
	cmd.AddCommand(newDaemonStatusCmd())
	cmd.AddCommand(newDaemonInstallCmd())
	cmd.AddCommand(newDaemonUninstallCmd())
	cmd.AddCommand(newDaemonRestartCmd())

	return cmd
}

func newDaemonRunCmd() *cobra.Command {
	var (
		once        bool
		intervalStr string
		stateDir    string
		selfTestRun bool
	)

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the backup daemon in the foreground (or one pass with --once)",
		Long: `Runs the daemon in the foreground, as systemd or launchd does. Every poll interval
it backs up each surface that is due, one at a time per surface, and runs any Fire
Drill the remote server asks for.

SIGINT or SIGTERM cancels the backup in progress and exits. A second signal
exits at once.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Cancelled on SIGINT or SIGTERM by Execute, which also puts the
			// default handling back so a second signal ends the process.
			ctx := cmd.Context()
			var stopping sync.Once
			announceStop := func() {
				stopping.Do(func() {
					fmt.Fprintln(os.Stderr, "\nStopping: cancelling any backup in progress. Send the signal again to exit now.")
				})
			}
			returned := make(chan struct{})
			defer close(returned)
			go func() {
				select {
				case <-ctx.Done():
				case <-returned:
					return
				}
				// Execute cancels the context after this returns as well;
				// that is not a signal and is not announced.
				select {
				case <-returned:
				default:
					announceStop()
				}
			}()

			resolvedStateDir := resolveStateDir(stateDir, cfg)
			if selfTestRun {
				// Run by a daemon about to switch to this release: the
				// config, the state and the flags as it would run them, and
				// nothing started.
				return daemonSelfTest(resolvedStateDir, intervalStr)
			}
			if err := os.MkdirAll(resolvedStateDir, 0700); err != nil {
				return fmt.Errorf("failed to create state directory: %w", err)
			}
			lockDir := filepath.Join(resolvedStateDir, "locks")
			if err := os.MkdirAll(lockDir, 0700); err != nil {
				return fmt.Errorf("failed to create locks directory: %w", err)
			}

			// Singleton daemon process lock
			daemonLockPath := filepath.Join(lockDir, "daemon.lock")
			releaseDaemonLock, err := acquireLock(daemonLockPath, daemonLockID, "")
			if err != nil {
				return err
			}
			defer releaseDaemonLock()

			// A poll interval that does not parse is refused, not replaced
			// with the default: an operator who typed "5min" asked for
			// something, and running on another value says nothing about it.
			interval := 5 * time.Minute
			if intervalStr != "" {
				d, err := time.ParseDuration(intervalStr)
				if err != nil || d <= 0 {
					return fmt.Errorf("--interval %q is not a positive duration such as 5m or 1h", intervalStr)
				}
				interval = d
			} else if cfg.Daemon.Interval != "" {
				d, err := time.ParseDuration(cfg.Daemon.Interval)
				if err != nil || d <= 0 {
					return fmt.Errorf("daemon.interval %q in the config is not a positive duration such as 5m or 1h", cfg.Daemon.Interval)
				}
				interval = d
			}
			// An export block that does not parse is refused before the
			// first pass, as the interval is.
			if cfg.Daemon.ExportTo != nil {
				if _, _, err := exportTargetOf(cfg.Daemon.ExportTo); err != nil {
					return err
				}
			}

			fmt.Printf("SafeGrd daemon %s started\n", Version)
			fmt.Printf("   Surfaces:            %d\n", len(cfg.Surfaces))
			fmt.Printf("   State directory:     %s\n", resolvedStateDir)
			if d := cfg.Daemon.ExportTo; d != nil {
				_, every, _ := exportTargetOf(d)
				fmt.Printf("   Export to:           %s, every %s (daemon.export_to)\n", exportWhere(d), model.ShortDuration(every))
			}
			// Said once, at start: a daemon with no token reports nothing, and
			// an enrolled host that lost its token must not look the same as
			// one reporting fine.
			if !hostIsEnrolled(cfg) {
				fmt.Printf("   Remote server:       not reporting (no server.token; standalone)\n")
			}
			if msg := unusedAlertBlock(cfg); msg != "" {
				fmt.Fprintf(os.Stderr, "Warning: %s\n", msg)
			}
			for _, msg := range ignoredConfigKeys(cfg) {
				fmt.Fprintf(os.Stderr, "Warning: %s\n", msg)
			}
			warnAboutSchedules(cfg)

			if len(cfg.Surfaces) == 0 {
				fmt.Println("No surfaces in the config, so there is nothing to back up. Add one, or run 'safegrd claim'.")
				if once {
					return nil
				}
			}

			if once {
				warnSQLiteOnce(cfg)
				warnStreamOnce(cfg)
			} else {
				startSQLiteFollowers(ctx, cfg)
				startStreamFollowers(ctx, cfg)
			}

			// Surfaces registered with the remote server during this process:
			// once per start, so a config change reaches the
			// console on the next restart without re-registering every tick.
			registered := map[string]bool{}

			if once {
				// No tick: a cron-driven run must not look like a resident
				// daemon, or it would be reported silent between runs and a
				// console "back up now" would wait for a daemon that does
				// not exist. A scheduler that runs the pass every --interval
				// says so, and is then one: it picks the request up on its
				// next run, and the console says when the runs stop.
				tick := time.Duration(0)
				if intervalStr != "" {
					tick = interval
				}
				err := reconcileSurfaces(ctx, cfg, resolvedStateDir, tick, registered)
				pingPass(ctx, cfg, resolvedStateDir, err)
				return err
			}
			if cfg.Daemon.MetricsAddr != "" {
				if err := startMetricsServer(ctx, cfg.Daemon.MetricsAddr, filepath.Join(resolvedStateDir, "daemon_state.json")); err != nil {
					return err
				}
				fmt.Printf("   Metrics:             http://%s/metrics\n", cfg.Daemon.MetricsAddr)
			}

			// Updates from the console: a resident daemon only, since a
			// single pass would never be there to check in after a switch.
			if hostUpdates, err = newUpdater(cfg.Daemon.Updates, cfg.Daemon.UpdatesURL, resolvedStateDir, os.Args[1:]); err != nil {
				return err
			}
			hostUpdates.beforeExec = releaseDaemonLock
			hostUpdates.start()
			fmt.Printf("   Updates:             %s\n", updatesWords(hostUpdates))
			fmt.Printf("   Poll interval:       %s (±10%% jitter)\n\n", interval)
			// A changed config, from `safegrd claim` or by hand, is read at
			// the start of each pass. The metrics address, the interval and
			// SQLite followers keep what they started with until a restart.
			watch := newConfigWatch()
			// An upgrade replaces the binary under a running daemon, which
			// goes on running the old one until it is restarted.
			binary := newBinaryWatch()

			// Initial pass immediately
			err = reconcileSurfaces(ctx, cfg, resolvedStateDir, interval, registered)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: first pass over the surfaces: %v\n", err)
			}
			pingPass(ctx, cfg, resolvedStateDir, err)
			hostUpdates.afterPass(ctx, lockDir)

			for {
				// Apply ±10% jitter to avoid thundering herd against remote server / storage
				jitterFactor := 0.9 + rand.Float64()*0.2
				sleepDur := time.Duration(float64(interval) * jitterFactor)
				slept := time.Now()

				select {
				case <-ctx.Done():
					announceStop()
					fmt.Println("Daemon stopped.")
					return nil
				case <-time.After(sleepDur):
					if step := clockStep(slept, time.Now(), interval); step != 0 {
						sayClockStep(step)
					}
					watch.reload()
					binary.check()
					err := reconcileSurfaces(ctx, cfg, resolvedStateDir, interval, registered)
					if err != nil {
						fmt.Fprintf(os.Stderr, "Error: pass over the surfaces: %v\n", err)
					}
					pingPass(ctx, cfg, resolvedStateDir, err)
					hostUpdates.afterPass(ctx, lockDir)
				}
			}
		},
	}

	cmd.Flags().BoolVar(&once, "once", false, "Back up every due surface once and exit, for cron or a Kubernetes CronJob")
	cmd.Flags().StringVar(&intervalStr, "interval", "", "How often to check which surfaces are due (default: daemon.interval, then 5m). "+
		"With --once, how often a scheduler runs the pass: the console then sends it Back up now and Drill now, and alerts when the runs stop")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "Directory for daemon state and locks")
	cmd.Flags().BoolVar(&selfTestRun, "self-test", false, "Load the config and state as the daemon would, print the version and exit")
	_ = cmd.Flags().MarkHidden("self-test") // run by a daemon checking a release before it switches to it

	return cmd
}

// pingPass pings daemon.ping_url after a pass: the URL when the pass ran,
// URL/fail when it could not, with how many surfaces are failing.
func pingPass(ctx context.Context, c *config.CLIConfig, stateDir string, passErr error) {
	if c.Daemon.PingURL == "" || ctx.Err() != nil {
		return
	}
	if passErr != nil {
		warnPing("", ping(ctx, "daemon.ping_url", c.Daemon.PingURL, "/fail", "The pass over the surfaces failed: "+passErr.Error()))
		return
	}
	st := loadDaemonState(filepath.Join(stateDir, "daemon_state.json"))
	failing := 0
	for _, s := range c.Surfaces {
		if ss := st.Surfaces[s.ID]; ss != nil && ss.ConsecutiveFailures > 0 {
			failing++
		}
	}
	warnPing("", ping(ctx, "daemon.ping_url", c.Daemon.PingURL, "",
		fmt.Sprintf("%d %s, %d failing", len(c.Surfaces), pluralWord(int64(len(c.Surfaces)), "surface", "surfaces"), failing)))
}

func resolveStateDir(explicit string, c *config.CLIConfig) string {
	if explicit != "" {
		return explicit
	}
	if c.Daemon.StateDir != "" {
		return c.Daemon.StateDir
	}
	home, err := os.UserHomeDir()
	if err == nil {
		return filepath.Join(home, ".safegrd")
	}
	return "/var/lib/safegrd"
}

func loadDaemonState(statePath string) *DaemonState {
	data, err := os.ReadFile(statePath)
	if err != nil {
		return &DaemonState{
			DaemonID:  uuid.New().String()[:8],
			UpdatedAt: time.Now().UTC(),
			Surfaces:  make(map[string]*SurfaceState),
		}
	}
	var state DaemonState
	if err := json.Unmarshal(data, &state); err != nil {
		return &DaemonState{
			DaemonID:  uuid.New().String()[:8],
			UpdatedAt: time.Now().UTC(),
			Surfaces:  make(map[string]*SurfaceState),
		}
	}
	if state.Surfaces == nil {
		state.Surfaces = make(map[string]*SurfaceState)
	}
	return &state
}

func saveDaemonState(statePath string, state *DaemonState) error {
	state.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmpFile := fmt.Sprintf("%s.tmp.%d", statePath, time.Now().UnixNano())
	if err := os.WriteFile(tmpFile, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmpFile, statePath)
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	// Signal 0 checks process existence without killing it on Unix. EPERM
	// is a process that exists and belongs to another user: a daemon running
	// as root, seen from a CLI run by someone else, is alive.
	if err := proc.Signal(syscall.Signal(0)); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	// A zombie answers signal 0 too. In a container whose first process
	// does not reap its children, a backup that was killed stays one.
	return !pidZombie(pid)
}

// pidZombie reports whether /proc says pid has exited and is waiting to be
// reaped. Where there is no /proc it says no.
func pidZombie(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// pid (comm) state …: comm may hold spaces and parentheses, so the
	// state is the field after the last ')'.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return false
	}
	return b[i+2] == 'Z'
}

// heldHere holds the paths of the locks this process has taken and not
// released. lockMu makes creating a lock file and recording it here one
// step for this process: between the two, another goroutine read the file,
// saw this process's PID on a lock heldHere did not name, took it for one
// an earlier daemon with the same PID left, and reclaimed it, so two
// goroutines held one lock (TestDaemonLockHasOneWinnerUnderContention failed
// about one run in eight).
var (
	heldHere sync.Map
	lockMu   sync.Mutex
)

// daemonLockID is the name the daemon's own lock is taken under.
const daemonLockID = "daemon"

func acquireLock(lockPath, surfaceID, snapshotID string) (func(), error) {
	info := LockInfo{
		PID:        os.Getpid(),
		StartTime:  time.Now().UTC(),
		SnapshotID: snapshotID,
		SurfaceID:  surfaceID,
	}
	mine, _ := json.Marshal(info)
	lockMu.Lock()
	defer lockMu.Unlock()

	// O_EXCL makes taking the lock one step. Reading, checking and then
	// writing let two daemons that started together both proceed.
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			_, werr := f.Write(mine)
			cerr := f.Close()
			if werr == nil {
				werr = cerr
			}
			if werr != nil {
				_ = os.Remove(lockPath) // best effort: we created it and could not fill it
				return nil, fmt.Errorf("failed to write lockfile %s: %w", lockPath, werr)
			}
			heldHere.Store(lockPath, true)
			return func() {
				lockMu.Lock()
				defer lockMu.Unlock()
				heldHere.Delete(lockPath)
				releaseLockFile(lockPath, mine)
			}, nil
		}
		if !os.IsExist(err) {
			return nil, fmt.Errorf("failed to create lockfile %s: %w", lockPath, err)
		}
		held, err := heldLock(lockPath, surfaceID)
		if err != nil {
			return nil, err
		}
		if err := reclaimStaleLock(lockPath, held, surfaceID); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("surface %s: could not take the lock at %s after reclaiming a stale one", surfaceID, lockPath)
}

// heldLock reads the lock another process holds and returns its bytes if it
// is stale, or an error naming who holds it if it is live.
func heldLock(lockPath, surfaceID string) ([]byte, error) {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, fmt.Errorf("surface %s: reading lockfile %s: %w", surfaceID, lockPath, err)
	}
	var lock LockInfo
	if jsonErr := json.Unmarshal(data, &lock); jsonErr != nil {
		// Unreadable: either a crash mid-write long ago, or another process
		// that created the file and has not written it yet. Only the first
		// is stale.
		if st, statErr := os.Stat(lockPath); statErr == nil && time.Since(st.ModTime()) < time.Minute {
			return nil, fmt.Errorf("surface %s backup is starting in another process", surfaceID)
		}
		return data, nil
	}
	// A lock naming this process was left by an earlier process that had
	// the same PID: the daemon is PID 1 in its container, and a container
	// restarted after a crash finds its own PID in the lock it left.
	// This process's own locks are in heldHere; one naming its PID that it
	// does not hold is the earlier process's.
	if _, mine := heldHere.Load(lockPath); (lock.PID == os.Getpid() && !mine) || !isPIDAlive(lock.PID) {
		return data, nil
	}
	if surfaceID == daemonLockID {
		// The daemon runs for as long as the host is up: its lock has no age
		// limit.
		return nil, fmt.Errorf("another daemon is running as PID %d (started %s)", lock.PID, lock.StartTime.Format(time.RFC3339))
	}
	if time.Since(lock.StartTime) <= 2*time.Hour {
		return nil, fmt.Errorf("surface %s backup is already in-progress by PID %d (started %s)", surfaceID, lock.PID, lock.StartTime.Format(time.RFC3339))
	}
	return data, nil
}

// reclaimStaleLock moves a stale lock aside. The rename is atomic, so of two
// processes reclaiming at once only one moves it; if what was moved is not
// the stale lock that was judged (another process took the lock in
// between), it is put back without overwriting anything.
func reclaimStaleLock(lockPath string, stale []byte, surfaceID string) error {
	aside := fmt.Sprintf("%s.stale-%d-%d", lockPath, os.Getpid(), time.Now().UnixNano())
	if err := os.Rename(lockPath, aside); err != nil {
		if os.IsNotExist(err) {
			return nil // someone else reclaimed it; try to take it
		}
		return fmt.Errorf("surface %s: reclaiming stale lockfile %s: %w", surfaceID, lockPath, err)
	}
	moved, err := os.ReadFile(aside)
	if err == nil && bytes.Equal(moved, stale) {
		var lock LockInfo
		if json.Unmarshal(stale, &lock) == nil {
			if surfaceID == daemonLockID {
				fmt.Fprintf(os.Stderr, "Warning: taking over the daemon lock an earlier daemon left (PID %d)\n", lock.PID)
			} else {
				fmt.Fprintf(os.Stderr, "Warning: reclaiming stale lock for surface %s (previous PID %d dead or timed out)\n", surfaceID, lock.PID)
			}
		}
		return os.Remove(aside)
	}
	// Not the lock we judged stale: hand it back. Link fails if a lock
	// exists again, so nothing is clobbered.
	linkErr := os.Link(aside, lockPath)
	_ = os.Remove(aside) // best effort: the link, or a newer lock, now holds the name
	if linkErr != nil && !os.IsExist(linkErr) {
		return fmt.Errorf("surface %s: restoring lockfile %s: %w", surfaceID, lockPath, linkErr)
	}
	return fmt.Errorf("surface %s backup started in another process while a stale lock was reclaimed", surfaceID)
}

// releaseLockFile removes the lock only while it is still the one this
// process wrote, so a lock reclaimed and retaken by another process is not
// deleted out from under it.
func releaseLockFile(lockPath string, mine []byte) {
	data, err := os.ReadFile(lockPath)
	if err != nil || !bytes.Equal(data, mine) {
		return
	}
	if err := os.Remove(lockPath); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "Warning: could not remove lockfile %s: %v\n", lockPath, err)
	}
}

// effectiveSchedule is the schedule a surface actually runs on: its own, or the
// config's defaults.schedule when it names none. A surface with no schedule of its own
// inherits from defaults.
func effectiveSchedule(c *config.CLIConfig, s config.SurfaceConfig) string {
	if strings.TrimSpace(s.Schedule) == "" && c != nil {
		return c.Defaults.Schedule
	}
	return s.Schedule
}

// applyConsoleSettings puts the console's schedule and retention, as last
// heard, over the config's. configured is the surface as its config has it.
func applyConsoleSettings(s, configured *config.SurfaceConfig, st *SurfaceState) {
	if st.ConsoleSchedule != "" {
		if _, err := model.ScheduleInterval(st.ConsoleSchedule); err == nil {
			s.Schedule = st.ConsoleSchedule
		} else {
			s.Schedule = configured.Schedule
		}
	}
	if st.ConsoleRetentionDays > 0 {
		s.RetentionDays = st.ConsoleRetentionDays
	}
	if len(st.ConsoleDrillChecks) > 0 {
		s.Drill = withConsoleDrillChecks(configured.Drill, st.ConsoleDrillChecks)
	}
}

// withConsoleDrillChecks is the surface's drill config with the console's
// checks after the config's own. A console check named like one in the config
// is left out: the host's config is the one its operator edits by hand. The
// config's struct is copied, never changed.
func withConsoleDrillChecks(d *config.DrillConfig, console []model.DrillCheck) *config.DrillConfig {
	var out config.DrillConfig
	if d != nil {
		out = *d
	}
	out.Checks = append([]model.DrillCheck(nil), out.Checks...)
	have := map[string]bool{}
	for _, c := range out.Checks {
		have[strings.TrimSpace(c.Name)] = true
	}
	for _, c := range console {
		// The remote server sends queries only; a command from it is never run.
		if strings.TrimSpace(c.Command) != "" || have[strings.TrimSpace(c.Name)] {
			continue
		}
		out.Checks = append(out.Checks, c)
	}
	return &out
}

// consoleSettingsSaid is the surfaces this process has already said run on
// the console's settings, so it is said once per start and not every tick.
var consoleSettingsSaid = map[string]bool{}

// sayConsoleSettingsInForce says, once per start, that the console's
// settings replace the config's. Otherwise an operator who edits the
// config's schedule and restarts the daemon would see nothing change and
// nothing said.
func sayConsoleSettingsInForce(s, configured *config.SurfaceConfig, st *SurfaceState) {
	if consoleSettingsSaid[st.SurfaceID] {
		return
	}
	var parts []string
	if s.Schedule != configured.Schedule {
		parts = append(parts, fmt.Sprintf("schedule %s (config: %s)", s.Schedule, configured.Schedule))
	}
	if s.RetentionDays != configured.RetentionDays {
		parts = append(parts, fmt.Sprintf("retention %d days", s.RetentionDays))
	}
	if len(parts) == 0 {
		return
	}
	consoleSettingsSaid[st.SurfaceID] = true
	fmt.Printf("Surface %s runs on settings from the console: %s. Clear them in the console to use the config.\n",
		st.SurfaceID, strings.Join(parts, ", "))
}

// noteConsoleSettings records what the remote server's heartbeat says the
// console chose, and says so once when it changes, reporting whether it did.
// A schedule this daemon cannot parse is refused out loud and the config's
// is kept.
func noteConsoleSettings(st *SurfaceState, configured *config.SurfaceConfig, hb *model.HeartbeatResponse) bool {
	changed := false
	if hb.Schedule != st.ConsoleSchedule {
		changed = true
		switch {
		case hb.Schedule == "":
			fmt.Printf("Surface %s: the schedule set in the console was cleared; back to the config's %s.\n",
				st.SurfaceID, configured.Schedule)
		default:
			if _, err := model.ScheduleInterval(hb.Schedule); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Surface %s: the console set the schedule %q, which this daemon cannot run (%v). "+
					"Keeping the config's %s; update safegrd.\n", st.SurfaceID, hb.Schedule, err, configured.Schedule)
			} else {
				fmt.Printf("Surface %s: the console set its schedule to %s, in place of the config's %s.\n",
					st.SurfaceID, hb.Schedule, configured.Schedule)
			}
		}
		st.ConsoleSchedule = hb.Schedule
	}
	if hb.RetentionDays != st.ConsoleRetentionDays {
		changed = true
		if hb.RetentionDays == 0 {
			fmt.Printf("Surface %s: the retention set in the console was cleared; new backups follow the config again.\n", st.SurfaceID)
		} else {
			fmt.Printf("Surface %s: the console set its retention to %d days. New backups are locked that long; "+
				"backups already taken keep the lock they were written with.\n", st.SurfaceID, hb.RetentionDays)
		}
		st.ConsoleRetentionDays = hb.RetentionDays
	}
	if hb.Paused != st.ConsolePaused || !sameTime(hb.PausedUntil, st.ConsolePausedUntil) {
		changed = true
		switch {
		case !hb.Paused:
			fmt.Printf("Surface %s: resumed in the console; scheduled backups run again.\n", st.SurfaceID)
		case hb.PausedUntil != nil:
			fmt.Printf("Surface %s: paused in the console until %s. No scheduled backup or drill runs until then; "+
				"a backup requested from the console still does.\n", st.SurfaceID, hb.PausedUntil.UTC().Format("2006-01-02 15:04 UTC"))
		default:
			fmt.Printf("Surface %s: paused in the console. No scheduled backup or drill runs until it is resumed; "+
				"a backup requested from the console still does.\n", st.SurfaceID)
		}
		st.ConsolePaused, st.ConsolePausedUntil = hb.Paused, hb.PausedUntil
	}
	if !sameDrillChecks(hb.DrillChecks, st.ConsoleDrillChecks) {
		changed = true
		if len(hb.DrillChecks) == 0 {
			fmt.Printf("Surface %s: the drill checks set in the console were cleared.\n", st.SurfaceID)
		} else {
			fmt.Printf("Surface %s: the console set %d drill checks, run after each drill that restores into a database.\n",
				st.SurfaceID, len(hb.DrillChecks))
		}
		st.ConsoleDrillChecks = hb.DrillChecks
	}
	return changed
}

func sameDrillChecks(a, b []model.DrillCheck) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// warnAboutSchedules says out loud, once per daemon start, every surface whose
// schedule the daemon will not run as written. The daemon still protects the
// surface (at the floor, or daily) because refusing over a typo would leave
// it unprotected; but a substitution should be surfaced to the operator.
func warnAboutSchedules(c *config.CLIConfig) {
	for _, s := range c.Surfaces {
		sched := effectiveSchedule(c, s)
		if interval, err := model.ScheduleInterval(sched); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Surface %s: %v.\n   Backing it up every %s instead. Fix the schedule and run 'safegrd config validate'.\n",
				s.ID, err, model.ShortDuration(interval))
		}
		if s.SkipIfUnchanged && !skipIfUnchanged(&s, c.Storage) {
			fmt.Fprintf(os.Stderr, "Warning: Surface %s: skip_if_unchanged does not apply on hosted storage, which records every run before it writes. Every scheduled run is backed up.\n", s.ID)
		}
		if _, err := model.ParseBlackout(s.Blackout); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Surface %s: %v.\n   Backing it up with no blackout window. Fix it and run 'safegrd config validate'.\n", s.ID, err)
		}
	}
}

// blackoutSaid is, per surface, the end of the last window the daemon said
// held its backup.
var blackoutSaid sync.Map

func blackoutNotSaid(surfaceID string, until time.Time) bool {
	prev, seen := blackoutSaid.Swap(surfaceID, until)
	return !seen || !prev.(time.Time).Equal(until)
}

// surfaceBlackout is a surface's blackout windows, none when they do not
// parse (warnAboutSchedules says so once).
func surfaceBlackout(s *config.SurfaceConfig) []model.BlackoutWindow {
	ws, err := model.ParseBlackout(s.Blackout)
	if err != nil {
		return nil
	}
	return ws
}

// warnIfStateUnsaved says out loud that the daemon could not record what it did.
//
// Both saves were `_ =`. The state file is what tells the next tick a surface
// was backed up, so a save that fails silently makes every surface look
// never-backed-up on every tick: a backup every five minutes, each one an
// object Object Lock will not let anyone delete. That is the retention blowout
// the schedule floor closes, arriving by another door.
func warnIfStateUnsaved(err error, path string) {
	if err == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "Error: could not save daemon state to %s: %v\n"+
		"   The next tick will not know this run happened and will back up again.\n", path, err)
}

// backupAttempts is how many times a backup is tried before the daemon waits
// for the next scheduled run, retryDelay the wait between tries.
const (
	backupAttempts = 3
	retryDelay     = 5 * time.Minute
)

func isSurfaceDue(s *config.SurfaceConfig, state *SurfaceState, now time.Time) (bool, time.Time) {
	// The problem, if any, is reported once at daemon start by
	// warnAboutSchedules rather than on every tick.
	interval, _ := model.ScheduleInterval(s.Schedule)

	// A last attempt or success in the future means this host's clock went
	// backwards (a bad NTP step, a VM restored from an image). Waiting for
	// the clock to catch up would stop backups for as long as it jumped, so
	// the surface is due now; the daemon says why once (clockWentBackwards).
	if now.Before(state.LastAttempt) || now.Before(state.LastSuccess) {
		return true, now
	}

	// A failed backup is tried again 5 minutes after the attempt, up to
	// backupAttempts tries in all; after that it waits one whole interval
	// from the last attempt, the next scheduled run. The backoff this
	// replaced only delayed: a daily surface that failed was not due again
	// until a day after its last success, while the alert promised a retry in
	// 5 minutes.
	if state.ConsecutiveFailures > 0 && !state.LastAttempt.IsZero() {
		next := state.LastAttempt.Add(retryDelay)
		if state.ConsecutiveFailures >= backupAttempts {
			every := interval
			if every <= 0 {
				every = 24 * time.Hour
			}
			next = state.LastAttempt.Add(every)
		}
		return !now.Before(next), next
	}

	// Never backed up -> due immediately
	if state.LastSuccess.IsZero() && state.LastChecked.IsZero() {
		return true, now
	}
	// A run that found nothing changed counts as a run: the schedule starts
	// again from it. So does a watched surface's check that found nothing new.
	last := state.LastSuccess
	if state.LastUnchanged.After(last) {
		last = state.LastUnchanged
	}
	if state.LastChecked.After(last) {
		last = state.LastChecked
	}

	// Fixed times: due at the schedule's first time after the last backup,
	// read on the surface's clock.
	if model.IsCron(s.Schedule) {
		if c, err := model.ParseCron(s.Schedule); err == nil {
			next := c.Next(last.In(surfaceClock(s))).UTC()
			if !next.IsZero() {
				return !now.Before(next), next
			}
		}
	}

	nextDue := last.Add(interval)
	return now.After(nextDue) || now.Equal(nextDue), nextDue
}

// errUnchanged is a run that found nothing changed and wrote no backup.
var errUnchanged = errors.New("nothing changed since the last backup")

// skipIfUnchanged reports whether a surface's run may write nothing. Hosted
// storage records a run on the remote server before it writes, so there it
// is not asked for, and the daemon says so once at start.
func skipIfUnchanged(s *config.SurfaceConfig, st config.StorageConfig) bool {
	return s.SkipIfUnchanged && st.Type != config.StorageTypeHosted
}

// surfaceClock is the location a surface's fixed times are read in: UTC
// unless it says clock: local.
func surfaceClock(s *config.SurfaceConfig) *time.Location {
	if strings.EqualFold(strings.TrimSpace(s.Clock), "local") {
		return time.Local
	}
	return time.UTC
}

// clockName is how the daemon names a surface's clock in what it prints.
func clockName(s *config.SurfaceConfig) string {
	if surfaceClock(s) == time.UTC {
		return "UTC"
	}
	return "local time"
}

// sameTime reports whether two optional times are the same instant.
func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// consolePaused reports whether the console's pause holds this surface's
// scheduled backups at now.
func consolePaused(st *SurfaceState, now time.Time) bool {
	return st.ConsolePaused && (st.ConsolePausedUntil == nil || now.Before(*st.ConsolePausedUntil))
}

// sayPaused tells a single pass why a due surface was skipped.
func sayPaused(s *config.SurfaceConfig, st *SurfaceState) {
	until := "until it is resumed"
	if st.ConsolePausedUntil != nil {
		until = "until " + st.ConsolePausedUntil.UTC().Format("2006-01-02 15:04 UTC")
	}
	fmt.Printf("Surface %s (%s): paused in the console %s. No scheduled backup.\n", s.ID, s.Type, until)
	fmt.Printf("   To back up now: safegrd backup --surface %s\n", s.ID)
}

// sayNotDue tells a single pass why a surface was skipped: it is not yet at
// its next scheduled backup, and the last attempt's failure if there was one.
func sayNotDue(s *config.SurfaceConfig, state *SurfaceState, now time.Time) {
	fmt.Printf("Surface %s (%s): not due. The next backup is at %s, in %s.\n",
		s.ID, s.Type, state.NextDue.Local().Format("2006-01-02 15:04"), state.NextDue.Sub(now).Round(time.Minute))
	if state.ConsecutiveFailures > 0 && state.LastError != "" {
		fmt.Printf("   The last attempt failed: %s\n", state.LastError)
	}
	fmt.Printf("   To back up now: safegrd backup --surface %s\n", s.ID)
}

// clockWentBackwards reports whether a surface's recorded times are ahead of
// this host's clock.
// clockStep is how far the wall clock moved beyond the time that passed
// between from and to, when that is more than tick: a clock set by hand or
// by NTP, a VM restored from an image, or a machine that was suspended.
// Go's monotonic reading, which a step does not move, is the time that
// passed. Zero otherwise.
func clockStep(from, to time.Time, tick time.Duration) time.Duration {
	return stepBeyond(to.Round(0).Sub(from.Round(0)), to.Sub(from), tick)
}

func stepBeyond(wall, elapsed, tick time.Duration) time.Duration {
	if d := wall - elapsed; d > tick || -d > tick {
		return d
	}
	return 0
}

// sayClockStep logs a step of the wall clock. Every surface's next backup and
// drill is reckoned from the clock each tick, so nothing waits on the old
// time: a backup recorded in what is now the future makes its surface due
// now (isSurfaceDue), and so does a drill.
func sayClockStep(step time.Duration) {
	dir := "forward"
	if step < 0 {
		dir, step = "back", -step
	}
	fmt.Fprintf(os.Stderr, "Warning: this host's clock moved %s by %s between two passes (a clock change, a restored VM, or a suspend). "+
		"Every surface's next backup and drill is reckoned from the new time. Check NTP if this was not a suspend.\n", dir, step.Round(time.Second))
}

// repeatedIDSaid is each repeated surface id the daemon has said, so a
// resident daemon says it once rather than every tick.
var repeatedIDSaid = map[string]bool{}

// repeatedSurfaceIDs counts the surfaces under each id, for the ids more
// than one surface uses.
func repeatedSurfaceIDs(surfaces []config.SurfaceConfig) map[string]int {
	count := map[string]int{}
	for _, s := range surfaces {
		if s.ID != "" {
			count[s.ID]++
		}
	}
	for id, n := range count {
		if n < 2 {
			delete(count, id)
		}
	}
	return count
}

func clockWentBackwards(state *SurfaceState, now time.Time) bool {
	return now.Before(state.LastAttempt) || now.Before(state.LastSuccess)
}

func reconcileSurfaces(ctx context.Context, c *config.CLIConfig, stateDir string, tick time.Duration, registered map[string]bool) error {
	// One answer per node for the pass: each surface, its erasures and its
	// drill asked for the same bucket and credentials again.
	ctx = withNodeMemo(ctx)
	statePath := filepath.Join(stateDir, "daemon_state.json")
	lockDir := filepath.Join(stateDir, "locks")
	daemonState := loadDaemonState(statePath)
	now := time.Now().UTC()
	hostExport.set(exportReport(c, daemonState))

	var hasErrors bool
	var drills []pendingDrill
	var restores []pendingRestore

	// A sandbox kept after a failed drill is removed once its day is up. Only
	// by a resident daemon: a pass run by hand beside it would stop the
	// cluster of a drill it is running.
	if tick > 0 {
		runner.SweepLocalSandboxes(stateDir)
	}

	// A drill still marked in flight took the last process down with it.
	for _, st := range daemonState.Surfaces {
		if st.DrillInFlight {
			st.DrillInFlight = false
			st.DrillFailures++
			st.setDrill(model.DrillStatusFailed, model.DrillReasonInterrupted, "")
			fmt.Fprintf(os.Stderr, "Error: Surface %s: the last Fire Drill did not finish; the daemon stopped during it. "+
				"Counted as a failure; the next is at least %s away.\n", st.SurfaceID, drillBackoff(st.DrillFailures))
		}
	}

	repeated := repeatedSurfaceIDs(c.Surfaces)
	saidThisPass := map[string]bool{}
	for _, surface := range c.Surfaces {
		if surface.ID == "" {
			continue
		}
		// Two surfaces under one id share its state and its repository, so
		// their backups would mix and a restore could bring back either.
		// Neither backs up until each has an id of its own.
		if n := repeated[surface.ID]; n > 1 {
			if !saidThisPass[surface.ID] && (tick == 0 || !repeatedIDSaid[surface.ID]) {
				saidThisPass[surface.ID] = true
				fmt.Fprintf(os.Stderr, "Error: Surface %s: %d surfaces in the config use this id, so none of them is backed up. Give each surface its own id.\n", surface.ID, n)
				repeatedIDSaid[surface.ID] = true
			}
			hasErrors = true
			continue
		}

		sState, exists := daemonState.Surfaces[surface.ID]
		if !exists {
			sState = &SurfaceState{
				SurfaceID:   surface.ID,
				SurfaceType: surface.Type,
			}
			daemonState.Surfaces[surface.ID] = sState
		}

		surface.Schedule = effectiveSchedule(c, surface)
		wasRetired := sState.Retired
		nodeID := surfaceNodeID(ctx, c, &surface, sState, registered)
		if nodeID == "" {
			// Retired in the console. Said to a single pass every time, and
			// to the daemon when it first hears it, not every tick.
			if tick == 0 || wasRetired != sState.Retired {
				fmt.Fprintf(os.Stderr, "Error: Surface %s: %s.\n", surface.ID, sState.Retired)
			}
			warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
			continue
		}
		// The console's settings as last heard, so the heartbeat reports
		// what this surface actually runs on; then whatever this heartbeat
		// says, which takes effect on this same tick.
		configured := surface
		applyConsoleSettings(&surface, &configured, sState)
		// Only a resident daemon probes: a single pass backs up or says why
		// it did not, which is the same check.
		sState.probe = probeResult{}
		if tick > 0 {
			sState.probe = probeSurface(ctx, c, &surface)
			shipErasuresOnTick(ctx, c, &surface, nodeID, sState)
			sayProbe(sState, sState.probe)
		}
		hb := sendHeartbeat(ctx, c, nodeID, sState, tick, &surface)
		if hb != nil {
			// The remote server answers, so what it missed while it did not
			// goes first, before this tick adds anything newer.
			resendUnsent(ctx, c, sState)
			if noteConsoleSettings(sState, &configured, hb) {
				consoleSettingsSaid[surface.ID] = true
			}
			surface = configured
			applyConsoleSettings(&surface, &configured, sState)
		}
		sayConsoleSettingsInForce(&surface, &configured, sState)

		if clockWentBackwards(sState, now) {
			// Whichever recorded time is ahead: a state with only a last
			// success printed the zero time of the attempt.
			ahead := sState.LastAttempt
			if sState.LastSuccess.After(ahead) {
				ahead = sState.LastSuccess
			}
			fmt.Fprintf(os.Stderr, "Warning: Surface %s: this host's clock is behind the last backup it recorded (%s); "+
				"it went backwards. Backing up now rather than waiting for it to catch up. Check NTP.\n",
				surface.ID, ahead.UTC().Format(time.RFC3339))
		}
		due, nextDue := isSurfaceDue(&surface, sState, now)
		if !due && tick == 0 && sState.ConsecutiveFailures > 0 {
			// The backoff keeps a daemon from retrying a broken
			// surface every few minutes. Someone running one pass by hand
			// has usually just fixed it, and wants it tried now; the
			// schedule still holds.
			retry := *sState
			retry.ConsecutiveFailures = 0
			due, nextDue = isSurfaceDue(&surface, &retry, now)
		}
		// A blackout window holds a scheduled backup until it ends. A console
		// request is someone asking now, so it is not held.
		var heldBy model.BlackoutWindow
		if due {
			if w, until, in := model.BlackoutAt(surfaceBlackout(&surface), now.In(surfaceClock(&surface))); in {
				due, nextDue, heldBy = false, until.UTC(), w
			}
		}
		// Paused in the console: a scheduled backup waits for the pause to
		// end. A console request is someone asking now, so it runs.
		paused := due && consolePaused(sState, now)
		if paused {
			due = false
		}
		sState.NextDue = nextDue

		// A console "back up now" is run once, by its id. TriggerBackup is
		// deliberately not read: it is true whenever the remote server has
		// not heard of a recent success, and obeying it would back up on
		// every tick whenever a report failed.
		requested := hb != nil && hb.BackupRequestID != "" && hb.BackupRequestID != sState.LastBackupRequestID
		if requested {
			sState.LastBackupRequestID = hb.BackupRequestID
		}

		if !due && !requested && heldBy.Text != "" && blackoutNotSaid(surface.ID, nextDue) {
			// Said once per window, and on every single pass: a backup that
			// is due and not taking place is news to whoever reads the log.
			fmt.Printf("Surface %s (%s): due, held by its blackout window %s %s. It backs up at %s.\n",
				surface.ID, surface.Type, heldBy.Text, clockName(&surface), nextDue.UTC().Format("2006-01-02 15:04 UTC"))
		} else if paused && !requested && tick == 0 {
			sayPaused(&surface, sState)
		} else if !due && !requested && tick == 0 {
			// A single pass that does nothing must say why, or it looks
			// like a run that hung or lost its output.
			sayNotDue(&surface, sState, now)
		}

		if due || requested {
			if requested && !due {
				fmt.Printf("Surface %s (%s): backup requested from the console.\n", surface.ID, surface.Type)
			} else {
				fmt.Printf("Surface %s (%s) is due for backup.\n", surface.ID, surface.Type)
			}
			fetchHeldSurfaceSecret(ctx, c, nodeID, &surface)
			// Said before the backup, so the console shows it running
			// rather than "requested" or nothing for as long as it takes.
			sState.backupRunning = true
			sendHeartbeat(ctx, c, nodeID, sState, tick, &surface)
			sState.backupRunning = false
			meta, err := backupSurfaceNow(ctx, c, &surface, sState, nodeID, lockDir, statePath, daemonState)
			if err != nil {
				hasErrors = true
				// No snapshot will end the backup the heartbeat above
				// announced. A single pass sends no later heartbeat, so the
				// console would show it running, and refuse a backup of the
				// surface elsewhere, for a day.
				sendHeartbeat(ctx, c, nodeID, sState, tick, &surface)
			} else if meta != nil {
				// The heartbeat that decided this pass's drill went before
				// this backup existed, so a surface's first backup was never
				// drilled until the next pass, and one `daemon run --once`
				// ended with a backup and no proof it restores. Asked again
				// now, the remote server names the snapshot just taken.
				hb = withDrillDecision(hb, sendHeartbeat(ctx, c, nodeID, sState, tick, &surface))
			}
		}

		// Fire Drills are decided by the remote server from the plan, never
		// by the host. Not due clears a stale "no key". Drills
		// run after every surface's backup, so a long drill of one surface
		// never delays another's backup.
		if hb != nil {
			if hb.TriggerFireDrill && hb.DrillSnapshotID != "" {
				s := surface
				// A sandbox drill checks the sandbox is not the surface's own
				// database, which needs the surface's credential.
				if s.Drill != nil {
					fetchHeldSurfaceSecret(ctx, c, nodeID, &s)
				}
				d := pendingDrill{surface: &s, state: sState, nodeID: nodeID, snapshotID: hb.DrillSnapshotID,
					stateDir: stateDir, sandboxIncluded: hb.SandboxDrillsIncluded}
				if hb.DrillRequestID != "" && hb.DrillRequestID != sState.LastDrillRequestID {
					d.requestID = hb.DrillRequestID
				}
				drills = append(drills, d)
			} else if sState.DrillStatus == model.DrillStatusNoKey {
				sState.setDrill("", "", "")
			}
			if hb.RestoreRequestID != "" && hb.RestoreRequestID != sState.LastRestoreRequestID {
				s := surface
				restores = append(restores, pendingRestore{surface: &s, state: sState, nodeID: nodeID, requestID: hb.RestoreRequestID})
			}
		}
		warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
	}

	for _, d := range drills {
		if ctx.Err() != nil {
			break
		}
		runUnattendedDrill(ctx, c, d, func() {
			warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
		})
	}

	// Restores asked for in the console, after the backups and drills of
	// this tick, so the backup a restore takes first is never one the
	// schedule is taking at the same time.
	for _, rq := range restores {
		if ctx.Err() != nil {
			break
		}
		runConsoleRestore(ctx, c, rq, lockDir, statePath, daemonState)
	}

	// Copies behind: the catch-up, at most every half hour per surface,
	// after the backups and drills of this tick.
	for _, surface := range c.Surfaces {
		if ctx.Err() != nil {
			break
		}
		st := daemonState.Surfaces[surface.ID]
		if st == nil || st.Retired != "" || !copySyncDue(st, time.Now().UTC()) {
			continue
		}
		node := st.ServerNodeID
		if node == "" {
			node = surface.ID
		}
		s := surface
		runCopySync(ctx, c, &s, node, st)
		warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
	}

	// WAL archives: base backups and bundles, after every backup and drill
	// for the same reason drills wait. A base backup of a large database
	// takes hours. Each failure says itself, once; it fails a single pass,
	// and a resident daemon does not repeat it as a failed backup on every
	// tick.
	var walFailed []string
	for _, surface := range c.Surfaces {
		if ctx.Err() != nil {
			break
		}
		st := daemonState.Surfaces[surface.ID]
		if surface.WAL == nil || st == nil || st.Retired != "" || !(surface.Type == "" || surfaceIsPostgres(&surface) || walIsSQLite(&surface) || walIsStream(&surface)) {
			continue
		}
		archiving := true
		if walIsSQLite(&surface) {
			walState(st).FollowError = sqliteFollowError(surface.ID)
			archiving = st.WAL.FollowError == ""
		} else if walIsStream(&surface) {
			walState(st).FollowError = streamFollowError(surface.ID)
			archiving = st.WAL.FollowError == ""
		} else {
			archiving = checkWALArchiver(ctx, c, &surface, st)
		}
		if !runWALWork(ctx, c, &surface, st, lockDir, time.Now().UTC()) || !archiving {
			walFailed = append(walFailed, surface.ID)
		}
		warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
	}

	// Expiry in the customer's own bucket, when they opted in: once a day.
	// A failure is said and retried tomorrow; it never fails the backups.
	// Each copy whose own expire_after_lock is set is pruned the same day,
	// by its own locks and min_keep.
	copyExpiry := false
	for _, cp := range c.Copies {
		copyExpiry = copyExpiry || cp.ExpireAfterLock
	}
	ownExpiry := c.Storage.ExpireAfterLock && (c.Storage.Type == config.StorageTypeS3 || c.Storage.Type == config.StorageTypeSFTP)
	if (ownExpiry || copyExpiry) && time.Since(daemonState.LastPrune) >= pruneEvery {
		daemonState.LastPrune = time.Now().UTC()
		out := pruneWriters{Out: os.Stdout, Err: os.Stderr}
		if ownExpiry {
			if r, err := pruneOwnBucket(ctx, c, pruneGrace, minKeepOf(c.Storage), false, out); err != nil {
				fmt.Fprintf(os.Stderr, "Error: Prune (storage.expire_after_lock): %v\n", err)
			} else {
				fmt.Printf("Prune: %s\n", r)
			}
		}
		if copyExpiry {
			for _, rc := range hostCopies(ctx, c) {
				if !rc.cfg.ExpireAfterLock {
					continue
				}
				if r, err := pruneStorage(ctx, c, rc.cfg, pruneGrace, minKeepOf(rc.cfg), false, out); err != nil {
					fmt.Fprintf(os.Stderr, "Error: Prune %s (copies expire_after_lock): %v\n", rc.name, err)
				} else {
					fmt.Printf("Prune %s: %s\n", rc.name, r)
				}
			}
		}
	}

	// The scheduled copy to the customer's own bucket or directory, after
	// everything this pass wrote, so it is in the copy.
	runScheduledExport(ctx, c, daemonState, time.Now().UTC())

	warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)

	if hasErrors {
		return fmt.Errorf("one or more surface backups failed during reconciliation")
	}
	if len(walFailed) > 0 && tick == 0 {
		return fmt.Errorf("WAL archiving failed for %s", strings.Join(walFailed, ", "))
	}
	return nil
}

// backupSurfaceNow runs one surface's backup under its lock and records the
// outcome in the daemon's state. It returns the snapshot it took, or nil with
// no error when another process holds the surface's lock, and the backup's
// error, if any.
func backupSurfaceNow(ctx context.Context, c *config.CLIConfig, surface *config.SurfaceConfig, sState *SurfaceState,
	nodeID, lockDir, statePath string, daemonState *DaemonState) (*model.SnapshotMetadata, error) {
	now := time.Now().UTC()

	// Acquire single-flight surface lock
	surfaceLockPath := filepath.Join(lockDir, fmt.Sprintf("%s.lock", surface.ID))
	releaseLock, err := acquireLock(surfaceLockPath, surface.ID, "")
	if err != nil {
		fmt.Printf("   Skipping %s: %v\n", surface.ID, err)
		return nil, nil
	}

	sState.LastAttempt = now
	warnPing(surface.ID, ping(ctx, "surfaces["+surface.ID+"].ping_url", surface.PingURL, "/start", ""))
	var (
		meta      *model.SnapshotMetadata
		plan      retentionPlan
		backupErr error
		postErr   error
	)
	// pre_backup must succeed for the backup to run: a hook that was meant to
	// quiesce the application and did not would make a backup of a moving
	// target, which is the thing the hook exists to prevent. The surface may
	// say otherwise (pre_backup_on_error).
	if surface.PreBackup != "" {
		backupErr = runPreBackup(ctx, surface)
	}
	if backupErr == nil {
		sState.notRecorded = ""
		meta, plan, backupErr = runSurfaceBackup(ctx, c, surface, nodeID, sState, filepath.Dir(lockDir))
	}
	unchanged := errors.Is(backupErr, errUnchanged)
	if unchanged {
		backupErr = nil
	}
	// A watched surface's check that found the backup it read last time:
	// rescheduled, and nothing reported, so the surface goes Overdue when
	// the other tool stops writing.
	if errors.Is(backupErr, errNothingNew) {
		releaseLock()
		sState.ConsecutiveFailures, sState.LastError, sState.BackupReason = 0, "", ""
		sState.LastChecked = time.Now().UTC()
		_, sState.NextDue = isSurfaceDue(surface, sState, sState.LastChecked)
		at := surface.Watch.URL
		if sState.Watched != nil && sState.Watched.URL != "" {
			at = sState.Watched.URL
		}
		said := fmt.Sprintf("no new backup at %s since %s", at, sState.Watched.Object.Modified.Format("2006-01-02 15:04 UTC"))
		fmt.Printf("Surface %s: %s.\n", surface.ID, said)
		warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
		// A check that wrote nothing has only the heartbeat to answer a
		// "back up now" from the console, and the heartbeat before this
		// check said a backup was running: without this one the request
		// stays open for a day and a second is refused as already made.
		// Not reported as "unchanged": Overdue follows the tool, not the
		// check.
		sendHeartbeat(ctx, c, nodeID, sState, 0, surface)
		// The check ran, so the ping started above is finished; the
		// server's Overdue says when the other tool stopped writing.
		warnPing(surface.ID, ping(ctx, "surfaces["+surface.ID+"].ping_url", surface.PingURL, "", "Checked "+surface.ID+": "+said))
		return nil, nil
	}
	// post_backup runs after every attempt, so whatever pre_backup paused is
	// resumed even when the backup fails. Its failure does not undo a backup
	// that was taken, but it is said out loud.
	if surface.PostBackup != "" {
		status, snapID := "success", ""
		if backupErr != nil {
			status = "failed"
		} else if unchanged {
			status = "unchanged"
		}
		if meta != nil {
			snapID = meta.SnapshotID
		}
		postErr = runHook(ctx, surface, "post_backup", surface.PostBackup,
			"SAFEGRD_BACKUP_STATUS="+status, "SAFEGRD_SNAPSHOT_ID="+snapID)
		if postErr != nil {
			fmt.Fprintf(os.Stderr, "Error: Surface %s: %v\n", surface.ID, postErr)
		}
	}
	releaseLock()

	if backupErr != nil {
		sState.ConsecutiveFailures++
		sState.LastError = backupErr.Error()
		sState.BackupReason = backupReasonOf(backupErr)
		fmt.Fprintf(os.Stderr, "Error: Surface %s backup failed: %v\n", surface.ID, backupErr)
	} else {
		sState.ConsecutiveFailures = 0
		sState.LastError, sState.BackupReason = "", ""
		// The backup is taken; a post_backup that failed is still reported,
		// since it may have left the application paused.
		if postErr != nil {
			sState.LastError, sState.BackupReason = postErr.Error(), model.BackupReasonPostBackupHook
		}
		if sState.notRecorded != "" {
			sState.LastError, sState.BackupReason = sState.notRecorded, model.BackupReasonNotRecorded
		}
		if unchanged {
			// Checked, and nothing to write: the newest backup is still
			// current, and the remote server hears so with the heartbeat.
			sState.LastUnchanged = time.Now().UTC()
			fmt.Printf("Surface %s: nothing changed since %s; no backup written (skip_if_unchanged).\n", surface.ID, sState.LastSnapshotID)
			// A backup reports itself; a check that wrote nothing has only
			// the heartbeat, and this pass's went before it ran.
			sendHeartbeat(ctx, c, nodeID, sState, 0, surface)
		} else {
			sState.LastSuccess = time.Now().UTC()
			if meta != nil {
				sState.LastSnapshotID = meta.SnapshotID
				sState.LastDurationMs, sState.LastSizeBytes = meta.DurationMs, meta.EncryptedSizeBytes
			}
			plan.record(sState.slots())
			fmt.Printf("Backed up surface %s\n", surface.ID)
			afterBackupCopies(ctx, c, surface, nodeID, meta, sState)
		}
	}
	// Recomputed from the attempt just made. Reset next due after success
	// so status reflects the next cycle.
	_, sState.NextDue = isSurfaceDue(surface, sState, time.Now().UTC())

	warnIfStateUnsaved(saveDaemonState(statePath, daemonState), statePath)
	// The check hears what the console shows: a backup that was taken and
	// not recorded, or whose post_backup failed, is a failure there too.
	suffix, body := "", "Backed up "+surface.ID
	switch {
	case sState.LastError != "":
		suffix, body = "/fail", "Surface "+surface.ID+": "+sState.LastError
	case unchanged:
		body = "Surface " + surface.ID + ": nothing changed since " + sState.LastSnapshotID
	case meta != nil:
		body = fmt.Sprintf("Backed up %s: %s (%s, %s)", surface.ID, meta.SnapshotID, formatBytes(meta.EncryptedSizeBytes),
			shortDuration(time.Duration(meta.DurationMs)*time.Millisecond))
	}
	warnPing(surface.ID, ping(ctx, "surfaces["+surface.ID+"].ping_url", surface.PingURL, suffix, body))
	if backupErr != nil {
		return nil, backupErr
	}
	return meta, nil
}

// backupStageError names the stage a backup failed at, so the daemon can
// report a reason as well as the words. The message is the wrapped error's.
type backupStageError struct {
	reason model.BackupReason
	err    error
}

func (e *backupStageError) Error() string { return e.err.Error() }
func (e *backupStageError) Unwrap() error { return e.err }

func stageErr(r model.BackupReason, err error) error {
	return &backupStageError{reason: r, err: err}
}

// backupReasonOf is the reason a failed backup reports. A full disk wins
// over the stage it was found at; a backup that failed somewhere no stage
// names is "other".
func backupReasonOf(err error) model.BackupReason {
	var he *hostedError
	var se *backupStageError
	switch {
	case errors.Is(err, diskspace.ErrNotEnoughDisk):
		return model.BackupReasonNoDisk
	case errors.As(err, &he) && he.Status == http.StatusInsufficientStorage:
		return model.BackupReasonQuota
	case errors.As(err, &se):
		return se.reason
	}
	return model.BackupReasonOther
}

// uploadErr is a failed upload of a stream another goroutine was producing.
// When the producer failed, the upload only saw the pipe close, so the
// producer's error is the one reported. A producer that did not fail is
// blocked on the pipe and never answers, so the wait is short.
func uploadErr(err error, producer <-chan error, what string) error {
	select {
	case perr := <-producer:
		return stageErr(model.BackupReasonSource, fmt.Errorf("%s: %w", what, perr))
	case <-time.After(2 * time.Second):
	}
	return stageErr(model.BackupReasonStorage, fmt.Errorf("storage upload failed: %w", err))
}

// runSurfaceBackup backs one surface up and reports it as nodeID (the child
// node the remote server assigned, or the surface's own id without one). The
// snapshot is written under the same id, so the node a restore finds on the
// remote server's record is the prefix it looks under.
func runSurfaceBackup(ctx context.Context, c *config.CLIConfig, s *config.SurfaceConfig, nodeID string, st *SurfaceState, stateDir string) (*model.SnapshotMetadata, retentionPlan, error) {
	var plan retentionPlan
	if len(s.Erasures) > 0 && !strings.EqualFold(s.Type, "postgres") {
		return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: erasures: applies to a PostgreSQL surface; remove it from this %s surface", s.ID, s.Type))
	}
	if s.Watch != nil {
		if len(s.Erasures) > 0 {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: erasures: needs a database this host backs up, not watch:", s.ID))
		}
		meta, err := runWatchCheck(ctx, c, s, nodeID, st, stateDir)
		return meta, plan, err
	}
	storageCfg := c.Storage
	if s.Storage != nil {
		storageCfg = *s.Storage
		if err := checkSurfaceStorage(ctx, c, &storageCfg); err != nil {
			return nil, plan, stageErr(model.BackupReasonStorage, err)
		}
	} else if err := routeProjectSink(ctx, c, &storageCfg, false, true); err != nil {
		return nil, plan, stageErr(model.BackupReasonStorage, err)
	}
	if nodeID != "" && storageCfg.NodeID == "" {
		storageCfg.NodeID = nodeID
	}
	storageCfg.RetentionDays = surfaceRetentionDays(c, s)
	// Hosted storage: a write lease, refused when the organization is full.
	lease, err := resolveHostedStorage(ctx, c, &storageCfg, true)
	if err != nil {
		return nil, plan, stageErr(model.BackupReasonStorage, err)
	}
	applyHeldSinkKey(ctx, c, &storageCfg)

	storageProvider, err := openStorage(ctx, c, storageCfg)
	if err != nil {
		return nil, plan, stageErr(model.BackupReasonStorage, fmt.Errorf("storage provider init failed: %w", err))
	}
	// Each archive is written to the surface's other buckets from the same
	// stream; a run of a repository is copied after it commits.
	storageProvider, st.copies, st.CopiesIgnored = teeCopies(ctx, c, s, nodeID, storageCfg, storageProvider)
	st.copiesWanted = len(st.copies)
	st.hasCopies = st.copiesWanted > 0

	pubKey := c.Encryption.PublicKey
	if s.Encryption != nil && s.Encryption.PublicKey != "" {
		pubKey = s.Encryption.PublicKey
	}
	level, err := config.ParseCompression(s.Compression)
	if err != nil {
		return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: %w", s.ID, err))
	}
	if pubKey == "" {
		return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("encryption public key missing for surface %s", s.ID))
	}

	snapshotID := fmt.Sprintf("snap-%s-%s", time.Now().UTC().Format("20060102-150405"), uuid.New().String()[:6])
	tiers := gfsTiers(c, s)
	if tiers == (gfs{}) {
		// On hosted storage the plan's tiers apply where the config sets none,
		// so a typical estate fits its quota.
		tiers = lease.gfs()
	}
	plan = planRetention(time.Now(), storageCfg.RetentionDays, tiers, st.slots())
	// Asked once: a repository run below replans under it (keptPlan).
	ownRule := ownLockRule(ctx, c, storageCfg)
	retentionUntil := plan.Until
	// Under worm_mode NONE nothing is locked, so no tier is claimed either.
	// On hosted storage the remote server decides the lock within the plan,
	// and a trial's locks end with the trial; the upload says what it kept.
	// Promising a date here and warning about a shorter one a line later was
	// the first thing a new customer read.
	// On hosted storage the upload's own line says the tier and the date the
	// remote server locked it to; a line here as well said it twice.
	if plan.Tier != "base" && storageCfg.WORMMode != config.WORMModeNone && storageCfg.Type != config.StorageTypeHosted {
		fmt.Printf("   Surface %s: kept as the %s copy, locked until %s\n", s.ID, plan.Tier, retentionUntil.UTC().Format("2006-01-02"))
	}

	switch strings.ToLower(s.Type) {
	case "files":
		roots := s.Roots
		if len(roots) == 0 {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s has no root paths specified", s.ID))
		}
		ff, err := fileFormat(s.Format)
		if err != nil {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: %w", s.ID, err))
		}
		source, err := objectStoreSourceOf(s)
		if err != nil {
			return nil, plan, stageErr(model.BackupReasonConfig, err)
		}
		if source != nil {
			// A bucket is one archive per backup: the incremental
			// repository walks a filesystem.
			if s.Format != "" && ff == formatRepo {
				return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s reads a bucket, which is backed up as one archive per run; set format: tar or leave it out", s.ID))
			}
			ff = formatTar
		}
		if ff == formatRepo {
			if storageCfg.NodeID == "" {
				storageCfg.NodeID = nodeID
			}
			plan = keptPlan(ownRule, plan, time.Now(), st.slots())
			kept := ownKeptRule(ownRule, plan, time.Now())
			meta, res, err := runRepoBackup(ctx, repoParams{
				SkipIfUnchanged: skipIfUnchanged(s, storageCfg),
				SurfaceID:       s.ID, Roots: roots, Excludes: s.Excludes, OneFS: s.OneFilesystem, StorageCfg: storageCfg,
				NodeID: nodeID, Recipient: pubKey,
				Retention: policy.Retention{Days: storageCfg.RetentionDays, KeepDaily: tiers.Days, KeepWeekly: tiers.Weeks, KeepMonthly: tiers.Months},
				Tier:      plan.Tier, Planned: plan.Until, SnapshotID: snapshotID, StateDir: stateDir, Out: os.Stdout,
				NewEpoch: st.newEpoch, Rescan: st.rescan, RecoverySealTo: recoveryDocSealTo(s, pubKey), Kept: kept, Copies: st.copies, Compression: level,
			})
			st.newEpoch, st.rescan = false, false
			if err != nil {
				return nil, plan, err
			}
			if res.Skipped {
				return nil, plan, errUnchanged
			}
			if res.Tier != plan.Tier {
				// A resumed opening run keeps the tier its epoch was opened
				// at, whatever the schedule offered this time. The slots it
				// did not take stay open for the next backup, which would
				// otherwise skip this month's copy.
				plan.DayKey, plan.WeekKey, plan.MonthKey = "", "", ""
				fmt.Printf("   Surface %s: kept at the epoch's %s tier. The %s slot stays open for the next backup.\n", s.ID, res.Tier, plan.Tier)
			}
			if hostIsEnrolled(c) {
				st.notRecorded = reportSnapshot(ctx, c, st, meta)
			}
			if kept != nil {
				keepOwnCopies(ctx, c, storageCfg, daemonPrivateKey(ctx, c), os.Stdout)
			}
			return meta, plan, nil
		}
		if len(roots) > 1 {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s lists %d roots; a tar surface backs up one, so give it format: repo or one root", s.ID, len(roots)))
		}
		started := time.Now()
		collector := dump.NewFileCollector(dump.FileCollectorConfig{
			RootDir:   roots[0],
			Excludes:  s.Excludes,
			Source:    source,
			SkipPaths: localStoragePaths(storageCfg),
		})
		rawStream, meta, err := collector.ScanAndStream(ctx)
		// What the walk left out is said out loud, even when the backup succeeds.
		warnSkipped(collector.Skipped())
		if err != nil {
			return nil, plan, stageErr(model.BackupReasonSource, fmt.Errorf("file collection failed: %w", err))
		}

		cipherReader, cipherWriter := io.Pipe()
		metricsChan := make(chan *crypto.StreamMetrics, 1)
		errChan := make(chan error, 1)

		go func() {
			m, encErr := crypto.EncryptStreamLevel(rawStream, cipherWriter, pubKey, level)
			if encErr != nil {
				_ = cipherWriter.CloseWithError(encErr)
				errChan <- encErr
				return
			}
			_ = cipherWriter.Close()
			metricsChan <- m
		}()

		storageURI, err := storageProvider.UploadSnapshot(ctx, snapshotID, cipherReader, -1, retentionUntil)
		if err != nil {
			return nil, plan, uploadErr(err, errChan, "reading the surface failed")
		}
		metrics := <-metricsChan

		meta.SnapshotID = snapshotID
		meta.NodeID = nodeID
		meta.StorageURI = storageURI
		now := time.Now().UTC()
		meta.CompletedAt = &now
		meta.DurationMs = backupMilliseconds(started)
		meta.Status = model.SnapshotStatusCompleted
		recordRetention(meta, storageCfg, retentionUntil)
		metrics.RecordInto(meta)
		meta.CalculateTotals()

		uploadSidecars(ctx, storageProvider, storageCfg, snapshotID, meta, recoveryDocSealTo(s, pubKey))
		if hostIsEnrolled(c) {
			st.notRecorded = reportSnapshot(ctx, c, st, meta)
		}
		return meta, plan, nil

	case "laravel":
		root, err := laravelSurfaceRoot(s)
		if err != nil {
			return nil, plan, stageErr(model.BackupReasonConfig, err)
		}
		// The connection comes from the app's .env unless the surface names
		// one of its own (a role made for backups).
		var dbURL string
		if s.DatabaseURL != "" || s.Credential != nil {
			if dbURL, err = resolveSurfaceDatabaseURL(ctx, c, s); err != nil {
				return nil, plan, err
			}
		}
		if storageCfg.NodeID == "" {
			storageCfg.NodeID = nodeID
		}
		plan = keptPlan(ownRule, plan, time.Now(), st.slots())
		kept := ownKeptRule(ownRule, plan, time.Now())
		meta, res, err := runRepoLaravelBackup(ctx, repoLaravelParams{
			repoDBParams: repoDBParams{
				SurfaceID: s.ID, DatabaseURL: dbURL, StorageCfg: storageCfg, NodeID: nodeID, Recipient: pubKey,
				Retention: policy.Retention{Days: storageCfg.RetentionDays, KeepDaily: tiers.Days, KeepWeekly: tiers.Weeks, KeepMonthly: tiers.Months},
				Tier:      plan.Tier, Planned: plan.Until, SnapshotID: snapshotID, StateDir: stateDir, Out: os.Stdout,
				NewEpoch: st.newEpoch, RecoverySealTo: recoveryDocSealTo(s, pubKey), Kept: kept, Copies: st.copies, Compression: level, Parallel: s.Parallel,
			},
			Root: root, Excludes: s.Excludes, Rescan: st.rescan, MigrationsTable: s.MigrationsTable,
		})
		st.newEpoch, st.rescan = false, false
		if err != nil {
			return nil, plan, err
		}
		if res.Tier != plan.Tier {
			plan.DayKey, plan.WeekKey, plan.MonthKey = "", "", ""
			fmt.Printf("   Surface %s: kept at the epoch's %s tier. The %s slot stays open for the next backup.\n", s.ID, res.Tier, plan.Tier)
		}
		if hostIsEnrolled(c) {
			st.notRecorded = reportSnapshot(ctx, c, st, meta)
		}
		if kept != nil {
			keepOwnCopies(ctx, c, storageCfg, daemonPrivateKey(ctx, c), os.Stdout)
		}
		return meta, plan, nil

	case "email":
		host := s.Host
		if host == "" {
			host = "imap.gmail.com"
		}
		port := s.Port
		if port == 0 {
			port = 993
		}
		user := s.Username
		pass, err := surfaceEmailPassword(ctx, s)
		if err != nil {
			return nil, plan, err
		}
		if user == "" || pass == "" {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("email credentials unresolved for surface %s", s.ID))
		}

		// The same private-CA trust `backup --email-ca-file` has: without it a
		// self-hosted mailbox could be backed up by hand and never by the daemon.
		tlsCfg, err := emailTLSConfig(host, emailCAFileFor(s))
		if err != nil {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: %w", s.ID, err))
		}

		started := time.Now()
		collector := dump.NewEmailCollector(dump.EmailCollectorConfig{
			Host:           host,
			Port:           port,
			Username:       user,
			Password:       pass,
			IncludeFolders: s.Folders,
			ExcludeFolders: []string{"[Gmail]/Spam", "[Gmail]/Trash"},
			TLSConfig:      tlsCfg,
		})
		rawStream, meta, err := collector.ScanAndStream(ctx, nil)
		if err != nil {
			return nil, plan, stageErr(model.BackupReasonSource, fmt.Errorf("email collection failed: %w", err))
		}

		cipherReader, cipherWriter := io.Pipe()
		metricsChan := make(chan *crypto.StreamMetrics, 1)
		errChan := make(chan error, 1)

		go func() {
			m, encErr := crypto.EncryptStreamLevel(rawStream, cipherWriter, pubKey, level)
			if encErr != nil {
				_ = cipherWriter.CloseWithError(encErr)
				errChan <- encErr
				return
			}
			_ = cipherWriter.Close()
			metricsChan <- m
		}()

		storageURI, err := storageProvider.UploadSnapshot(ctx, snapshotID, cipherReader, -1, retentionUntil)
		if err != nil {
			return nil, plan, uploadErr(err, errChan, "reading the surface failed")
		}
		metrics := <-metricsChan

		meta.SnapshotID = snapshotID
		meta.NodeID = nodeID
		meta.StorageURI = storageURI
		now := time.Now().UTC()
		meta.CompletedAt = &now
		meta.DurationMs = backupMilliseconds(started)
		meta.Status = model.SnapshotStatusCompleted
		recordRetention(meta, storageCfg, retentionUntil)
		metrics.RecordInto(meta)
		meta.CalculateTotals()

		uploadSidecars(ctx, storageProvider, storageCfg, snapshotID, meta, recoveryDocSealTo(s, pubKey))
		if hostIsEnrolled(c) {
			st.notRecorded = reportSnapshot(ctx, c, st, meta)
		}
		return meta, plan, nil

	default: // "postgres"
		dbURL, err := resolveSurfaceDatabaseURL(ctx, c, s)
		if err != nil {
			return nil, plan, err
		}
		if dbURL == "" {
			if s.FromSafeGrd() {
				// The held credential did not come back: the warning above
				// says why, usually an unreachable remote server.
				return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s has no connection string: the remote server "+
					"holds it and did not release it. The next run asks again. To back up while the server is down, keep the "+
					"credential on this host (credential: {from: env, name: VAR})", s.ID))
			}
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("database URL unresolved for surface %s", s.ID))
		}
		// A database surface is a run of its repository unless it says
		// format: tar.
		dbFormat := strings.ToLower(strings.TrimSpace(s.Format))
		if dbFormat == "" && repoDatabaseKind(dump.SurfaceTypeOfURL(dbURL)) {
			dbFormat = formatRepo
		}
		// The erasure record is kept by a PostgreSQL repository run: a
		// surface that names one and cannot keep it is refused, never
		// backed up as if it had.
		if len(s.Erasures) > 0 && (dbFormat != formatRepo || dump.SurfaceTypeOfURL(dbURL) != model.SurfaceTypePostgres) {
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: erasures: applies to a PostgreSQL surface in repo format (the default); "+
				"remove format: tar, or remove erasures:", s.ID))
		}
		switch dbFormat {
		case "", formatTar:
		case formatRepo:
			if !repoDatabaseKind(dump.SurfaceTypeOfURL(dbURL)) {
				return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: format: repo takes a database; leave format out for this one", s.ID))
			}
			if storageCfg.NodeID == "" {
				storageCfg.NodeID = nodeID
			}
			plan = keptPlan(ownRule, plan, time.Now(), st.slots())
			kept := ownKeptRule(ownRule, plan, time.Now())
			meta, res, err := runRepoDatabaseBackup(ctx, repoDBParams{
				SkipIfUnchanged: skipIfUnchanged(s, storageCfg),
				SurfaceID:       s.ID, DatabaseURL: dbURL, StorageCfg: storageCfg, NodeID: nodeID, Recipient: pubKey,
				Retention: policy.Retention{Days: storageCfg.RetentionDays, KeepDaily: tiers.Days, KeepWeekly: tiers.Weeks, KeepMonthly: tiers.Months},
				Tier:      plan.Tier, Planned: plan.Until, SnapshotID: snapshotID, StateDir: stateDir, Out: os.Stdout,
				NewEpoch: st.newEpoch, ChangeLog: s.ChangeLog, RolesWithoutPasswords: s.RolesWithoutPasswords,
				RecoverySealTo: recoveryDocSealTo(s, pubKey), Kept: kept, Copies: st.copies, Compression: level, Parallel: s.Parallel,
				Erasures: s.Erasures, ErasuresRetainUntil: planRetention(time.Now(), storageCfg.RetentionDays, tiers, nil).Until,
			})
			st.newEpoch, st.rescan = false, false
			if err != nil {
				return nil, plan, err
			}
			if res.Skipped {
				return nil, plan, errUnchanged
			}
			if res.Tier != plan.Tier {
				plan.DayKey, plan.WeekKey, plan.MonthKey = "", "", ""
				fmt.Printf("   Surface %s: kept at the epoch's %s tier. The %s slot stays open for the next backup.\n", s.ID, res.Tier, plan.Tier)
			}
			if hostIsEnrolled(c) {
				st.notRecorded = reportSnapshot(ctx, c, st, meta)
			}
			if kept != nil {
				keepOwnCopies(ctx, c, storageCfg, daemonPrivateKey(ctx, c), os.Stdout)
			}
			return meta, plan, nil
		default:
			return nil, plan, stageErr(model.BackupReasonConfig, fmt.Errorf("surface %s: format %q is not tar or repo", s.ID, s.Format))
		}

		dumper := dump.NewDumper(dump.EngineTypeNative, dbURL)
		if nd, ok := dumper.(*dump.NativeDumper); ok {
			nd.RolesWithoutPasswords = s.RolesWithoutPasswords
		}
		dumpReader, dumpWriter := io.Pipe()
		cipherReader, cipherWriter := io.Pipe()

		metaChan := make(chan *model.SnapshotMetadata, 1)
		dumpErrChan := make(chan error, 1)
		go func() {
			m, dumpErr := dumper.Dump(ctx, "", dumpWriter)
			if dumpErr != nil {
				_ = dumpWriter.CloseWithError(dumpErr)
				dumpErrChan <- dumpErr
				return
			}
			_ = dumpWriter.Close()
			metaChan <- m
		}()

		metricsChan := make(chan *crypto.StreamMetrics, 1)
		encErrChan := make(chan error, 1)
		go func() {
			m, encErr := crypto.EncryptStreamLevel(dumpReader, cipherWriter, pubKey, level)
			if encErr != nil {
				_ = cipherWriter.CloseWithError(encErr)
				encErrChan <- encErr
				return
			}
			_ = cipherWriter.Close()
			metricsChan <- m
		}()

		storageURI, err := storageProvider.UploadSnapshot(ctx, snapshotID, cipherReader, -1, retentionUntil)
		if err != nil {
			return nil, plan, uploadErr(err, dumpErrChan, "database dump failed")
		}

		var dumpMeta *model.SnapshotMetadata
		select {
		case dumpErr := <-dumpErrChan:
			return nil, plan, stageErr(model.BackupReasonSource, fmt.Errorf("database dump failed: %w", dumpErr))
		case dumpMeta = <-metaChan:
		}

		var metrics *crypto.StreamMetrics
		select {
		case encErr := <-encErrChan:
			return nil, plan, fmt.Errorf("encryption failed: %w", encErr)
		case metrics = <-metricsChan:
		}

		dumpMeta.SnapshotID = snapshotID
		dumpMeta.NodeID = nodeID
		dumpMeta.StorageURI = storageURI
		now := time.Now().UTC()
		if dumpMeta.CreatedAt.IsZero() {
			dumpMeta.CreatedAt = now
		}
		dumpMeta.CompletedAt = &now
		dumpMeta.Status = model.SnapshotStatusCompleted
		recordRetention(dumpMeta, storageCfg, retentionUntil)
		metrics.RecordInto(dumpMeta)
		dumpMeta.CalculateTotals()

		uploadSidecars(ctx, storageProvider, storageCfg, snapshotID, dumpMeta, recoveryDocSealTo(s, pubKey))
		if hostIsEnrolled(c) {
			st.notRecorded = reportSnapshot(ctx, c, st, dumpMeta)
		}
		return dumpMeta, plan, nil
	}
}

func newDaemonStatusCmd() *cobra.Command {
	var (
		jsonOut  bool
		stateDir string
	)

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show each surface's schedule, last backup and next due time",
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedStateDir := resolveStateDir(stateDir, cfg)
			statePath := filepath.Join(resolvedStateDir, "daemon_state.json")
			daemonState := loadDaemonState(statePath)

			// last_success and next_due are human-readable summary strings
			// ("Never", "Due now", or timestamp string).
			// The *_at pair beside them is RFC3339 or absent for machine parsing.
			type SurfaceStatusView struct {
				ID            string `json:"id"`
				Type          string `json:"type"`
				Schedule      string `json:"schedule"`
				LastSuccess   string `json:"last_success"`
				LastSuccessAt string `json:"last_success_at,omitempty"`
				NextDue       string `json:"next_due"`
				NextDueAt     string `json:"next_due_at,omitempty"`
				Failures      int    `json:"consecutive_failures"`
				Status        string `json:"status"`
				LastSnapshot  string `json:"last_snapshot_id,omitempty"`
				LastError     string `json:"last_error,omitempty"`
				// BackupReason, DrillStatus and DrillReason are the codes the
				// daemon reports to the remote server; the words are LastError
				// and DrillDetail.
				BackupReason model.BackupReason `json:"backup_reason,omitempty"`
				DrillStatus  model.DrillStatus  `json:"drill_status,omitempty"`
				DrillReason  model.DrillReason  `json:"drill_reason,omitempty"`
				DrillDetail  string             `json:"drill_detail,omitempty"`
				// Unsent counts backups whose record the remote server has
				// not received yet; the daemon sends them when it answers.
				Unsent int `json:"unsent_records,omitempty"`
				// ScheduleProblem is set when the daemon is not running the
				// schedule as written (clamped to the floor, or unreadable
				// and fallback to daily).
				ScheduleProblem string `json:"schedule_problem,omitempty"`
				// ScheduleSource is "console" when the schedule was set there
				// in place of the config's.
				ScheduleSource string `json:"schedule_source,omitempty"`
			}

			views := make([]SurfaceStatusView, 0, len(cfg.Surfaces))
			for _, s := range cfg.Surfaces {
				st, ok := daemonState.Surfaces[s.ID]
				lastSucc := "Never"
				lastSuccAt := ""
				nextDueStr := "Due now"
				nextDueAt := ""
				failures := 0
				lastSnap := ""
				lastErr := ""
				var backupReason model.BackupReason
				var drillStatus model.DrillStatus
				var drillReason model.DrillReason
				drillDetail := ""
				unsent := 0
				status := "OK"

				if ok && st != nil {
					if !st.LastSuccess.IsZero() {
						lastSucc = st.LastSuccess.UTC().Format("2006-01-02 15:04 UTC")
						lastSuccAt = st.LastSuccess.UTC().Format(time.RFC3339)
					}
					if !st.NextDue.IsZero() {
						nextDueAt = st.NextDue.UTC().Format(time.RFC3339)
						if time.Now().UTC().After(st.NextDue) {
							nextDueStr = "Due now"
						} else {
							nextDueStr = st.NextDue.UTC().Format("2006-01-02 15:04 UTC")
						}
					}
					failures = st.ConsecutiveFailures
					lastSnap = st.LastSnapshotID
					lastErr = st.LastError
					backupReason, drillStatus, drillReason, drillDetail = st.BackupReason, st.DrillStatus, st.DrillReason, st.DrillDetail
					unsent = len(st.Unsent)
					if failures > 0 {
						status = fmt.Sprintf("FAILED (%d)", failures)
					}
				}

				sched := effectiveSchedule(cfg, s)
				schedProblem, schedSource := "", ""
				if _, err := model.ScheduleInterval(sched); err != nil {
					schedProblem = err.Error()
				}
				// A schedule set in the console is the one the daemon runs,
				// so it is the one shown, with where it came from.
				if ok && st != nil && st.ConsoleSchedule != "" {
					if _, err := model.ScheduleInterval(st.ConsoleSchedule); err == nil {
						sched, schedProblem, schedSource = st.ConsoleSchedule, "", "console"
					}
				}

				views = append(views, SurfaceStatusView{
					ScheduleProblem: schedProblem,
					ScheduleSource:  schedSource,
					ID:              s.ID,
					Type:            s.Type,
					Schedule:        sched,
					LastSuccess:     lastSucc,
					LastSuccessAt:   lastSuccAt,
					NextDue:         nextDueStr,
					NextDueAt:       nextDueAt,
					Failures:        failures,
					Status:          status,
					LastSnapshot:    lastSnap,
					LastError:       lastErr,
					BackupReason:    backupReason,
					DrillStatus:     drillStatus,
					DrillReason:     drillReason,
					DrillDetail:     drillDetail,
					Unsent:          unsent,
				})
			}

			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"daemon_id": daemonState.DaemonID,
					"surfaces":  views,
					"state_dir": resolvedStateDir,
				})
			}

			fmt.Println("SafeGrd daemon status")
			fmt.Printf("   Daemon ID:   %s\n", daemonState.DaemonID)
			fmt.Printf("   State dir:   %s\n\n", resolvedStateDir)

			if len(views) == 0 {
				fmt.Println("No surfaces in the config.")
				return nil
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(w, "SURFACE ID\tTYPE\tSCHEDULE\tLAST SUCCESS\tNEXT DUE\tSTATUS")
			for _, v := range views {
				sched := v.Schedule
				if v.ScheduleSource == "console" {
					sched += " (console)"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					v.ID, v.Type, sched, v.LastSuccess, v.NextDue, v.Status)
			}
			w.Flush()
			for _, v := range views {
				if v.Unsent > 0 {
					fmt.Printf("   %s: %d backup record(s) not yet received by the remote server; sent when it answers.\n", v.ID, v.Unsent)
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "Print the status as JSON on stdout")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "Directory for daemon state and locks")

	return cmd
}

func newDaemonInstallCmd() *cobra.Command {
	var (
		printOnly bool
		userScope bool
	)

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install the daemon as a service (systemd, launchd or Task Scheduler)",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := daemonServiceSpec(userScope)
			if err != nil {
				return err
			}

			var body, targetPath string
			if runtime.GOOS == "darwin" {
				body, targetPath = launchdPlist(svc), launchdPath(userScope)
			} else {
				body, targetPath = systemdUnit(svc, userScope), systemdPath(userScope)
			}
			if printOnly {
				fmt.Print(body)
				return nil
			}
			if targetPath == "" {
				return fmt.Errorf("could not work out where to install the service: no home directory")
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return fmt.Errorf("failed to create %s: %w", filepath.Dir(targetPath), err)
			}
			// The service's filesystem is read-only except for these, so the
			// daemon cannot create them itself. Made now, owned by whoever owns
			// the config, so the same person's own safegrd commands can write
			// there too.
			for _, w := range svc.writable {
				if _, err := os.Stat(w); err == nil {
					continue
				}
				if err := os.MkdirAll(w, 0700); err != nil {
					return fmt.Errorf("failed to create %s, which the daemon writes to: %w", w, err)
				}
				if err := chownLike(w, svc.configPath); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: created %s but could not give it to the config's owner: %v\n", w, err)
				}
			}
			if err := os.WriteFile(targetPath, []byte(body), 0644); err != nil {
				return fmt.Errorf("failed to write the service file %s (try sudo, or --user): %w", targetPath, err)
			}

			fmt.Printf("Installed %s\n", targetPath)
			fmt.Printf("   Config:     %s\n   State:      %s\n", svc.configPath, svc.stateDir)
			// It used to stop here and print the command that starts it, so a
			// host the console said was "installed as a service that starts at
			// boot" ran nothing until someone ran one more command.
			var steps [][]string
			var manual string
			switch {
			case runtime.GOOS == "darwin":
				// A reinstall replaces a loaded job: boot it out first.
				_ = exec.Command("launchctl", strings.Fields(launchctlCommand("bootout", userScope, ""))[1:]...).Run()
				steps = [][]string{strings.Fields(strings.TrimPrefix(launchctlCommand("bootstrap", userScope, targetPath), "sudo "))}
				manual = launchctlCommand("bootstrap", userScope, targetPath)
			case userScope:
				steps = [][]string{{"systemctl", "--user", "daemon-reload"}, {"systemctl", "--user", "enable", "--now", "safegrd"}}
				manual = "systemctl --user daemon-reload && systemctl --user enable --now safegrd"
			default:
				steps = [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "enable", "--now", "safegrd"}}
				manual = "sudo systemctl daemon-reload && sudo systemctl enable --now safegrd"
			}
			for _, st := range steps {
				if out, err := exec.Command(st[0], st[1:]...).CombinedOutput(); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: installed, not started: %s %s failed: %v %s\n   Start it with:\n   %s\n",
						st[0], strings.Join(st[1:], " "), err, strings.TrimSpace(string(out)), manual)
					return nil
				}
			}
			fmt.Printf("Started. It runs now and at every %s.\n", map[bool]string{true: "login", false: "boot"}[userScope])
			if userScope && runtime.GOOS != "darwin" {
				fmt.Println("   To keep it running after you log out:\n   loginctl enable-linger $USER")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&printOnly, "print", false, "Print the service definition to stdout and install nothing")
	cmd.Flags().BoolVar(&userScope, "user", false, "Install for this user (runs at login) instead of system-wide (runs at boot)")

	return cmd
}

// daemonService is what a service definition needs to run the daemon exactly
// as `safegrd daemon run` runs here: the same binary, config and state.
type daemonService struct {
	exe, configPath, stateDir, home string
	writable                        []string
}

// daemonServiceSpec resolves the paths a service definition names, all
// absolute. The unit used to run "safegrd daemon run" with no --config, so a
// system service looked for /root/.safegrd/config.yaml instead of the config
// of the person who enrolled, and with ProtectSystem=strict and no
// ReadWritePaths it could not write its own state.
func daemonServiceSpec(userScope bool) (daemonService, error) {
	exe, err := os.Executable()
	if err != nil {
		return daemonService{}, fmt.Errorf("cannot find the safegrd binary to run: %w", err)
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	configPath := cfgFile
	c := cfg
	home, _ := os.UserHomeDir()
	// Under sudo, HOME is root's on Debian, Ubuntu and RHEL, and the config
	// is in the home of the person who ran sudo: the one 'safegrd enroll'
	// wrote, which is where every next step tells them to run this. The
	// unit runs as root, as it does with --config, so its HOME and its
	// state stay root's: files root writes stay out of that person's home.
	if invoker := sudoInvoker(); configPath == "" && invoker != nil {
		configPath = filepath.Join(invoker.HomeDir, ".safegrd", "config.yaml")
		if _, err := os.Stat(configPath); err == nil {
			loaded, err := config.LoadCLIConfig(configPath)
			if err != nil {
				return daemonService{}, fmt.Errorf("could not read %s, the config of %s, who ran sudo: %w", configPath, invoker.Username, err)
			}
			c = loaded
		}
	}
	if configPath == "" {
		if configPath, err = config.DefaultConfigFile(); err != nil {
			return daemonService{}, fmt.Errorf("cannot find the config to run with: %w", err)
		}
	}
	if configPath, err = filepath.Abs(configPath); err != nil {
		return daemonService{}, err
	}
	if _, err := os.Stat(configPath); err != nil {
		return daemonService{}, fmt.Errorf("the service would run with %s, which cannot be read (%v).\n"+
			"  Enroll this host first (safegrd enroll), or name the config the service runs with:\n"+
			"    sudo safegrd --config /path/to/config.yaml daemon install", configPath, err)
	}
	stateDir, err := filepath.Abs(resolveStateDir("", c))
	if err != nil {
		return daemonService{}, err
	}
	svc := daemonService{exe: exe, configPath: configPath, stateDir: stateDir, home: home, writable: []string{stateDir}}
	// Installed by install.sh: the service runs whatever release `current`
	// points at, and may move it, which is how the console updates the host.
	if l, _ := detectLayout(); l != nil {
		svc.exe = filepath.Join(l.root, "current", "safegrd")
		svc.writable = append(svc.writable, l.root)
	}
	// A local sink is written to by the daemon, so it must be writable under
	// the unit's read-only filesystem too.
	addLocal := func(sc config.StorageConfig) {
		if sc.Type == config.StorageTypeLocal && sc.LocalPath != "" {
			if abs, err := filepath.Abs(sc.LocalPath); err == nil {
				svc.writable = append(svc.writable, abs)
			}
		}
	}
	addLocal(c.Storage)
	for _, s := range c.Surfaces {
		if s.Storage != nil {
			addLocal(*s.Storage)
		}
	}
	return svc, nil
}

// sudoInvoker is the account that ran sudo, when this runs as root under
// sudo for someone other than root, or nil.
func sudoInvoker() *user.User {
	if os.Geteuid() != 0 {
		return nil
	}
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil || u.HomeDir == "" {
		return nil
	}
	return u
}

func (s daemonService) args() []string {
	return []string{s.exe, "--config", s.configPath, "daemon", "run", "--state-dir", s.stateDir}
}

// serviceRoot is prefixed to the system-wide service paths. It is empty
// outside tests, which point it at a directory of their own so that a
// service installed on the machine running them does not decide the result.
var serviceRoot string

func systemdPath(userScope bool) string {
	if !userScope {
		return filepath.Join(serviceRoot, "/etc/systemd/system/safegrd.service")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config/systemd/user/safegrd.service")
}

// noDaemonInstalled is what restart says on a host with no service: the
// console's setup step and claim told every host to restart a daemon, and
// one that never installed it got launchctl's "Could not find service".
const noDaemonInstalled = "no daemon service is installed on this host, so there is nothing to restart. " +
	"Install it, and it reads the config when it starts: safegrd daemon install. " +
	"Or take one pass now: safegrd daemon run --once"

// daemonServiceInstalled reports whether a system or user service file for
// the daemon exists. Windows' Task Scheduler is not looked for; it says yes.
func daemonServiceInstalled() bool {
	if runtime.GOOS == "windows" {
		return true
	}
	path := systemdPath
	if runtime.GOOS == "darwin" {
		path = launchdPath
	}
	for _, user := range []bool{false, true} {
		if p := path(user); p != "" {
			if _, err := os.Stat(p); err == nil {
				return true
			}
		}
	}
	return false
}

// installedUserScope reports whether only the user-scoped service is
// installed on this host.
func installedUserScope() bool {
	path := systemdPath
	if runtime.GOOS == "darwin" {
		path = launchdPath
	}
	_, systemErr := os.Stat(path(false))
	_, userErr := os.Stat(path(true))
	return systemErr != nil && userErr == nil
}

func launchdPath(userScope bool) string {
	if !userScope {
		return filepath.Join(serviceRoot, "/Library/LaunchDaemons/dev.safegrd.daemon.plist")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Library/LaunchAgents/dev.safegrd.daemon.plist")
}

// systemdUnit is a unit for this host. A system unit keeps the hardening and
// names every path the daemon writes; a user unit cannot use ProtectSystem, and
// is wanted by default.target because multi-user.target does not exist in a user
// manager.
func systemdUnit(s daemonService, userScope bool) string {
	quoted := make([]string, 0, 7)
	for _, a := range s.args() {
		quoted = append(quoted, systemdQuote(a))
	}
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=SafeGrd backup daemon\n")
	if !userScope {
		b.WriteString("Wants=network-online.target\nAfter=network-online.target\n")
	}
	b.WriteString("\n[Service]\nType=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	b.WriteString("Restart=on-failure\nRestartSec=10\nNoNewPrivileges=true\n")
	if s.home != "" {
		fmt.Fprintf(&b, "Environment=%s\n", systemdQuote("HOME="+s.home))
	}
	if !userScope {
		// The filesystem is read-only to the daemon except for what it
		// writes: its state and locks, and a local sink if it has one.
		b.WriteString("ProtectSystem=strict\nPrivateTmp=true\n")
		// "-": a path that does not exist is skipped rather than failing the
		// unit (e.g. 226/NAMESPACE when a local sink directory does not yet exist).
		for _, w := range s.writable {
			fmt.Fprintf(&b, "ReadWritePaths=-%s\n", systemdQuote(w))
		}
	}
	b.WriteString("\n[Install]\n")
	if userScope {
		b.WriteString("WantedBy=default.target\n")
	} else {
		b.WriteString("WantedBy=multi-user.target\n")
	}
	return b.String()
}

func systemdQuote(v string) string {
	if !strings.ContainsAny(v, " \t\"'\\") {
		return v
	}
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(v) + "\""
}

// launchctlCommand is the launchctl line a person runs to start or stop the
// job: bootstrap and bootout into the user's GUI domain or the system domain.
// load and unload are deprecated, and unload names a plist that uninstall
// has just removed.
func launchctlCommand(verb string, userScope bool, plist string) string {
	domain, sudo := "system", "sudo "
	if userScope {
		domain, sudo = fmt.Sprintf("gui/%d", os.Getuid()), ""
	}
	if verb == "bootstrap" {
		return fmt.Sprintf("%slaunchctl bootstrap %s %s", sudo, domain, plist)
	}
	return fmt.Sprintf("%slaunchctl %s %s/dev.safegrd.daemon", sudo, verb, domain)
}

// launchdPlist logs beside the state rather than to /tmp, where the log was
// readable by every user on the machine.
func launchdPlist(s daemonService) string {
	var args strings.Builder
	for _, a := range s.args() {
		fmt.Fprintf(&args, "        <string>%s</string>\n", html.EscapeString(a))
	}
	logPath := html.EscapeString(filepath.Join(s.stateDir, "daemon.log"))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.safegrd.daemon</string>
    <key>ProgramArguments</key>
    <array>
%s    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, args.String(), logPath, logPath)
}

func newDaemonUninstallCmd() *cobra.Command {
	var userScope bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the daemon service",
		RunE: func(cmd *cobra.Command, args []string) error {
			targetPath, stop := systemdPath(userScope), "sudo systemctl disable --now safegrd"
			if userScope {
				stop = "systemctl --user disable --now safegrd"
			}
			if runtime.GOOS == "darwin" {
				targetPath, stop = launchdPath(userScope), launchctlCommand("bootout", userScope, "")
			}
			// Stop it first. Removing the file used to leave the job running,
			// and said so, which made removing one service two commands.
			if _, err := os.Stat(targetPath); err == nil {
				stopArgs := strings.Fields(strings.TrimPrefix(stop, "sudo "))
				if out, err := exec.Command(stopArgs[0], stopArgs[1:]...).CombinedOutput(); err == nil {
					fmt.Printf("Stopped: %s\n", strings.TrimPrefix(stop, "sudo "))
					stop = ""
				} else if len(out) > 0 {
					fmt.Fprintf(os.Stderr, "Warning: could not stop it (%s). It may not have been running.\n", strings.TrimSpace(string(out)))
				}
			}
			// It printed "Removed" whether or not anything was, including
			// when the delete was refused for want of sudo.
			switch err := os.Remove(targetPath); {
			case os.IsNotExist(err):
				fmt.Printf("Nothing to remove: %s does not exist.\n", targetPath)
				return nil
			case err != nil:
				return fmt.Errorf("could not remove %s (try sudo, or --user for a user service): %w", targetPath, err)
			}
			fmt.Printf("Removed %s\n", targetPath)
			if stop != "" {
				fmt.Printf("   If it is still running, stop it with:\n   %s\n", stop)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&userScope, "user", false, "The service installed with --user")
	return cmd
}

func newDaemonRestartCmd() *cobra.Command {
	var userScope bool
	cmd := &cobra.Command{
		Use:   "restart",
		Short: "Restart the installed daemon service",
		RunE: func(cmd *cobra.Command, args []string) error {
			// It printed "Signaling daemon service restart..." and restarted
			// nothing; it now runs the service manager and says what happened.
			// Without --user it restarts whichever scope is installed: after
			// `install --user` it used to aim at the system service and fail.
			if !daemonServiceInstalled() {
				return errors.New(noDaemonInstalled)
			}
			if !cmd.Flags().Changed("user") {
				userScope = installedUserScope()
			}
			var name string
			var argv []string
			switch {
			case runtime.GOOS == "darwin" && userScope:
				name, argv = "launchctl", []string{"kickstart", "-k", fmt.Sprintf("gui/%d/dev.safegrd.daemon", os.Getuid())}
			case runtime.GOOS == "darwin":
				name, argv = "launchctl", []string{"kickstart", "-k", "system/dev.safegrd.daemon"}
			case userScope:
				name, argv = "systemctl", []string{"--user", "restart", "safegrd"}
			default:
				name, argv = "systemctl", []string{"restart", "safegrd"}
			}
			out, err := exec.Command(name, argv...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s failed (a system service needs sudo; a user one needs --user): %v\n%s",
					name, strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
			}
			fmt.Printf("Restarted: %s %s\n", name, strings.Join(argv, " "))
			return nil
		},
	}
	cmd.Flags().BoolVar(&userScope, "user", false, "The service installed with --user")
	return cmd
}

// hostIsEnrolled decides whether the daemon reports at all: a host with a
// configured server URL and token.
func hostIsEnrolled(c *config.CLIConfig) bool {
	return c.ServerURL != "" && c.ServerToken != ""
}

// emailCAFileFor is the CA bundle a daemon email surface trusts: its own
// ca_file, else $SAFEGRD_EMAIL_CA_FILE for every surface on the host.
func emailCAFileFor(s *config.SurfaceConfig) string {
	if s.CAFile != "" {
		return s.CAFile
	}
	return os.Getenv("SAFEGRD_EMAIL_CA_FILE")
}

// surfaceRetentionDays is how long a surface's backups are locked: its own
// retention_days, else its own storage block's, else the config's storage.
// Registration reports the same number the backup is locked for.
func surfaceRetentionDays(c *config.CLIConfig, s *config.SurfaceConfig) int {
	switch {
	case s.RetentionDays > 0:
		return s.RetentionDays
	case s.Storage != nil && s.Storage.RetentionDays > 0:
		return s.Storage.RetentionDays
	}
	return c.Storage.RetentionDays
}
