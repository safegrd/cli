package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/safegrd/cli/pkg/config"
	"github.com/safegrd/cli/pkg/dump"
	"github.com/safegrd/cli/pkg/model"
	"github.com/safegrd/cli/pkg/repo/cache"
	"github.com/safegrd/cli/pkg/repo/check"
	"github.com/safegrd/cli/pkg/repo/format"
	"github.com/safegrd/cli/pkg/repo/policy"
	"github.com/safegrd/cli/pkg/repo/read"
	"github.com/safegrd/cli/pkg/repo/sink"
	"github.com/safegrd/cli/pkg/repo/unseal"
	"github.com/safegrd/cli/pkg/repo/write"
	"github.com/safegrd/cli/pkg/runner"
	"github.com/safegrd/cli/pkg/storage"
)

// Files surfaces are stored in one of two formats.
const (
	formatTar  = "tar"
	formatRepo = "repo"
)

// fileFormat resolves a format flag or setting. Unset is repo: incremental
// backups are the default for files; format: tar keeps one archive per backup.
func fileFormat(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", formatRepo:
		return formatRepo, nil
	case formatTar:
		return formatTar, nil
	}
	return "", fmt.Errorf("format %q is not tar or repo", v)
}

// repoSurfaceID names the repository of an ad-hoc `backup --files`: the
// same roots always land in the same repository, so each run uploads only
// what changed since the last.
func repoSurfaceID(roots []string) string {
	clean := make([]string, len(roots))
	for i, r := range roots {
		if abs, err := filepath.Abs(r); err == nil {
			r = abs
		}
		clean[i] = filepath.ToSlash(filepath.Clean(r))
	}
	sort.Strings(clean)
	sum := sha256.Sum256([]byte(strings.Join(clean, "\n")))
	return "files-" + hex.EncodeToString(sum[:])[:12]
}

// repoBackend opens where a repository's objects go for this storage.
func repoBackend(ctx context.Context, c *config.CLIConfig, storageCfg config.StorageConfig) (sink.Backend, error) {
	node := strings.TrimSpace(storageCfg.NodeID)
	switch storageCfg.Type {
	case config.StorageTypeLocal, "":
		p := storageCfg.LocalPath
		if p == "" {
			p = "./safegrd-storage"
		}
		d, err := sink.NewDir(p, node)
		if err != nil {
			return nil, err
		}
		return sink.NewDirect(d), nil
	case config.StorageTypeS3:
		if hostedLayout(storageCfg) {
			if node == "" {
				return nil, errors.New("storage.layout: hosted needs storage.node_id to name one host's repositories")
			}
			bs, err := hostedLayoutRepos(ctx, storageCfg, node)
			if err != nil {
				return nil, err
			}
			return bs[0], nil
		}
		prov, err := storage.NewS3Storage(ctx, storageCfg)
		if err != nil {
			return nil, err
		}
		client, bucket, prefix, mode := prov.ObjectStore()
		return sink.NewDirect(&sink.S3{Client: client, Bucket: bucket, Prefix: prefix, Mode: mode}), nil
	case config.StorageTypeHosted:
		return newHostedRepo(c, storageCfg)
	case config.StorageTypeSFTP:
		st, err := sftpRepoStore(storageCfg, node)
		if err != nil {
			return nil, err
		}
		return sink.NewDirect(st), nil
	}
	return nil, fmt.Errorf("storage type %q holds no repository", storageCfg.Type)
}

// epochURI names where an epoch's objects are, as a snapshot report gives it.
func epochURI(b sink.Backend, e format.Epoch, surfaceID string) string {
	if u, ok := b.(interface{ EpochURI(format.Epoch) string }); ok {
		return u.EpochURI(e)
	}
	// A directory on this host is named as an archive in one is, file://,
	// which is how guard tells that nothing locks it.
	if d, ok := b.(*sink.Direct); ok {
		if dir, ok := d.S.(*sink.Dir); ok {
			return "file://" + filepath.Join(dir.Describe(), "repo", surfaceID, e.EpochID)
		}
	}
	return b.Describe() + "/" + path.Join("repo", surfaceID, e.EpochID)
}

// repoParams are one repository backup.
type repoParams struct {
	SurfaceID  string
	Roots      []string
	Excludes   []string
	OneFS      *bool
	StorageCfg config.StorageConfig
	NodeID     string
	Recipient  string
	Retention  policy.Retention
	Tier       string
	Planned    time.Time
	NewEpoch   bool
	Rescan     bool
	SnapshotID string
	StateDir   string
	// Out receives the progress lines; stderr gets warnings either way.
	Out io.Writer
	// RecoverySealTo seals the recovery document to this recipient; ""
	// writes it as text.
	RecoverySealTo string
	// Kept is the rule this run writes under in the host's own bucket when
	// its project locks only the kept copies; nil locks every object.
	Kept *sink.KeptRule
	// Copies are the other buckets the run is written to as it goes.
	Copies []resolvedCopy
	// Compression is the zstd level, 1 to 19; 0 is the default.
	Compression int
	// SkipIfUnchanged writes nothing when nothing changed (write.Options).
	SkipIfUnchanged bool
}

// openedWhy says why a run opened its epoch, for the line that says so.
func openedWhy(r *write.Result) string {
	if r.Damaged != "" {
		why := r.Damaged
		if len(why) > 100 {
			why = why[:100] + "..."
		}
		return "the last drill found objects of the previous epoch damaged or missing: " + why
	}
	return reasonText(r.Reason)
}

// noteDrillDamage marks the drilled snapshot's epoch damaged when the drill
// found its stored objects damaged or missing, so the surface's next backup
// opens a new epoch instead of referencing them again. Every backup until
// then would have printed "complete" over a snapshot that cannot restore.
func noteDrillDamage(stateDir, surfaceID string, rs *repoSnapshot, report *model.VerificationReport) {
	why, ok := report.StoredObjectsDamaged()
	if !ok || rs == nil {
		return
	}
	if err := cache.MarkDamaged(cache.Dir(stateDir, surfaceID), rs.Epoch.Epoch.EpochID, why); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: %s: the drill found stored objects damaged or missing, and this host could not record it (%v). Run 'safegrd backup --surface %s --new-epoch' so the next backup uploads everything again.\n", surfaceID, err, surfaceID)
		return
	}
	fmt.Fprintf(os.Stderr, "Warning: %s: the drill found stored objects of epoch %s damaged or missing. The next backup starts a new epoch and uploads everything once.\n", surfaceID, rs.Epoch.Epoch.EpochID)
}

func reasonText(reason string) string {
	switch reason {
	case format.ReasonFirst:
		return "first backup"
	case format.ReasonMonth:
		return "the month turned"
	case format.ReasonCacheLost:
		return "this host's cache of the last epoch is gone"
	case format.ReasonRetentionIncreased:
		return "retention was increased"
	case format.ReasonFormat:
		return "the repository format changed"
	case format.ReasonRequested:
		return "--new-epoch"
	case format.ReasonRecipient:
		return "the public key changed"
	case format.ReasonChurn:
		return "this month's changes outgrew the first backup"
	case format.ReasonFull:
		return "hosted storage keeps each backup on its own"
	case format.ReasonDamaged:
		return "a drill found stored objects of the last epoch damaged or missing"
	}
	return reason
}

// onceThisMonth is " once this month" for an epoch that runs to the end of
// its month, so later runs upload only what changed, and "" for one that
// holds a single backup and ends with its lock.
func onceThisMonth(e format.Epoch) string {
	end := e.PlannedEnd.UTC()
	if e.Reason == format.ReasonFull || end.Day() != 1 || end.Hour() != 0 || end.Minute() != 0 || end.Sub(e.OpenedAt) < 24*time.Hour {
		return ""
	}
	return " once this month"
}

func shortDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	ms := d.Milliseconds()
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	tenths := (ms + 50) / 100
	if tenths < 600 {
		return fmt.Sprintf("%.1fs", float64(tenths)/10.0)
	}
	secs := (ms + 500) / 1000
	min := secs / 60
	rem := secs % 60
	return fmt.Sprintf("%dm %ds", min, rem)
}

func pluralWord(n int64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// runRepoBackup writes one snapshot of a files surface into its repository
// and returns the metadata it recorded in the sidecar. Reporting it to the
// remote server is the caller's: a manual backup and the daemon differ there.
func runRepoBackup(ctx context.Context, p repoParams) (*model.SnapshotMetadata, *write.Result, error) {
	out := p.Out
	if out == nil {
		out = io.Discard
	}
	b, err := repoBackend(ctx, cfg, p.StorageCfg)
	if err != nil {
		return nil, nil, err
	}
	if d, ok := b.(*sink.Direct); ok && p.Kept != nil {
		d.Rule = p.Kept
	}
	wb, multi := runCopies(ctx, b, p.Copies)
	label := "[" + p.SurfaceID + "]"
	locked := repoLocked(p.StorageCfg)
	skip := append(localStoragePaths(p.StorageCfg), filepath.Join(p.StateDir, "cache"))
	started := time.Now()
	var meta *model.SnapshotMetadata
	host, _ := os.Hostname()
	setRunCopyDocs(multi, p.Copies, p.NodeID, p.SurfaceID, p.RecoverySealTo, func() *model.SnapshotMetadata { return meta })
	res, err := write.Run(ctx, wb, write.Options{
		SurfaceID: p.SurfaceID, Roots: p.Roots, Excludes: p.Excludes, OneFilesystem: p.OneFS, SkipPaths: skip,
		StateDir: p.StateDir, Recipient: p.Recipient, Retention: p.Retention, Tier: p.Tier, Planned: p.Planned,
		NewEpoch: p.NewEpoch, Rescan: p.Rescan, Host: host, SnapshotID: p.SnapshotID, SkipIfUnchanged: p.SkipIfUnchanged, Compression: p.Compression,
		OnStart: func(r *write.Result) {
			if r.Opened {
				fmt.Fprintf(out, "%s Epoch %s opened (%s). Every file is uploaded%s.\n", label, r.Epoch.EpochID, openedWhy(r), onceThisMonth(r.Epoch))
			}
			if r.Resumed {
				fmt.Fprintf(out, "%s Resuming epoch %s: %d %s (%s) already uploaded %s reused.\n", label, r.Epoch.EpochID,
					r.AdoptedPacks, pluralWord(int64(r.AdoptedPacks), "pack", "packs"), formatBytes(r.AdoptedBytes),
					pluralWord(int64(r.AdoptedPacks), "is", "are"))
			}
			if !r.Opened && !r.Resumed {
				fmt.Fprintf(out, "%s Incremental, in epoch %s: only what changed since the last run is uploaded.\n", label, r.Epoch.EpochID)
			}
		},
		RecoveryDoc: repoRecoveryDoc(p.StorageCfg, p.NodeID, p.SurfaceID, p.RecoverySealTo, func() *model.SnapshotMetadata { return meta }),
		Sidecar: func(r *write.Result) ([]byte, error) {
			now := time.Now().UTC()
			meta = &model.SnapshotMetadata{
				SnapshotID:         p.SnapshotID,
				NodeID:             p.NodeID,
				SurfaceType:        model.SurfaceTypeFiles,
				CreatedAt:          r.Snapshot.CreatedAt,
				CompletedAt:        &now,
				Status:             model.SnapshotStatusCompleted,
				RawSizeBytes:       r.Snapshot.Stats.LogicalBytes,
				EncryptedSizeBytes: r.WrittenBytes,
				Sha256Checksum:     r.Snapshot.ContentRoot,
				StorageURI:         epochURI(b, r.Epoch, p.SurfaceID),
				FileStats:          &model.FileStatsSummary{TotalFiles: r.Snapshot.Stats.Files, TotalDirectories: int(r.Snapshot.Stats.Dirs)},
				DurationMs:         backupMilliseconds(started),
				Format:             model.SnapshotFormatRepo,
				EpochID:            r.Epoch.EpochID,
				ObjectClass:        r.Class,
			}
			recordRetention(meta, p.StorageCfg, repoKeptUntil(r, repoLocked(p.StorageCfg)))
			meta.Unlocked = repoLocked(p.StorageCfg) && !repoRunLocked(r, true)
			meta.KeptUntil = keptBeyondLock(r)
			meta.CalculateTotals()
			return json.MarshalIndent(meta, "", "  ")
		},
	})
	if err != nil {
		return nil, nil, err
	}
	if res.Skipped {
		fmt.Fprintf(out, "%s Nothing changed since the last run: no backup written.\n", label)
		return nil, res, nil
	}
	snap := res.Snapshot
	if len(snap.Skipped) > 0 {
		var s []string
		for _, sk := range snap.Skipped {
			s = append(s, sk.Path+" ("+sk.Reason+")")
		}
		warnSkipped(s)
	}
	for _, p := range snap.Inconsistent {
		fmt.Fprintf(os.Stderr, "Warning: %s /%s changed while it was read, twice. The second read is stored, and the next run reads it again.\n", label, p)
	}
	if res.CacheWarning != "" {
		fmt.Fprintf(os.Stderr, "Warning: %s %s\n", label, res.CacheWarning)
	}
	if res.RecoveryWarning != "" {
		fmt.Fprintf(os.Stderr, "Warning: %s %s\n", label, res.RecoveryWarning)
	}
	if res.Excluded > 0 && len(p.Excludes) > 0 {
		fmt.Fprintf(out, "%s Left out %s %s matching the exclusions given (%s).\n", label, formatNumber(res.Excluded),
			pluralWord(res.Excluded, "entry", "entries"), strings.Join(p.Excludes, ", "))
	}
	took := shortDuration(time.Duration(meta.DurationMs) * time.Millisecond)
	if res.Class == format.ClassOpening {
		fmt.Fprintf(out, "%s %s files, %s read, %s stored in %d %s, %s.\n", label, formatNumber(snap.Stats.Files),
			formatBytes(res.ReadBytes), formatBytes(res.WrittenBytes), snap.Stats.NewPacks, pluralWord(snap.Stats.NewPacks, "pack", "packs"), took)
	} else {
		// A renamed or touched file is read again and stores nothing new.
		reread := ""
		if res.ReReadFiles > 0 {
			reread = ", " + formatNumber(res.ReReadFiles) + " read again with no new content"
		}
		fmt.Fprintf(out, "%s %s files, %s changed%s, %s read, %s stored in %d %s, %s.\n", label, formatNumber(snap.Stats.Files),
			formatNumber(res.ChangedFiles), reread, formatBytes(res.ReadBytes), formatBytes(res.WrittenBytes), snap.Stats.NewPacks,
			pluralWord(snap.Stats.NewPacks, "pack", "packs"), took)
	}
	printRepoKept(out, label, res, locked)
	noteRunCopies(multi, p.Copies, meta)
	return meta, res, nil
}

// repoLocked reports whether a repository on this storage is under Object
// Lock: hosted storage always is, a local directory never, and a bucket
// unless worm_mode is NONE.
func repoLocked(sc config.StorageConfig) bool {
	switch sc.Type {
	case config.StorageTypeHosted:
		// The remote server says NONE for a backup it keeps unlocked: a
		// trial's, before anyone signed up for it.
		return sc.WORMMode != config.WORMModeNone
	case config.StorageTypeLocal, "":
		return false
	}
	mode, err := sc.ResolveWORMMode()
	return err != nil || mode != config.WORMModeNone
}

// repoKeptUntil is the date a run's snapshot is recorded and printed with.
// Under Object Lock it is the lock every object of the run carries, which
// is the epoch's lock for the run's class: the planned retention can be
// shorter (two days for a one-off backup), but nothing can delete the
// objects before the lock ends, and the record said "locked until" the
// shorter date while the bucket held them for weeks. Without a lock it is
// how long the snapshot is kept.
func repoKeptUntil(res *write.Result, locked bool) time.Time {
	if res.Decision.Known {
		return res.Decision.Until().UTC()
	}
	if locked {
		if lock := res.Epoch.RetainUntil(res.Class); !lock.IsZero() {
			return lock.UTC()
		}
	}
	return res.Snapshot.RetainUntil.UTC()
}

// keptBeyondLock is when a locked run is deleted, when the remote server
// keeps it past its lock; nil otherwise.
func keptBeyondLock(res *write.Result) *time.Time {
	d := res.Decision
	if !d.Known || !d.Locked || !d.KeptUntil.After(d.LockUntil) {
		return nil
	}
	t := d.KeptUntil.UTC()
	return &t
}

// repoRunLocked reports whether the run's objects are under a lock: the
// storage's lock, unless the remote server wrote this run unlocked.
func repoRunLocked(res *write.Result, locked bool) bool {
	if res.Decision.Known {
		return locked && res.Decision.Locked
	}
	return locked
}

// printRepoKept prints the line that closes a run: how long its snapshot is
// kept, and whether it is locked for that long.
func printRepoKept(out io.Writer, label string, res *write.Result, locked bool) {
	snap := res.Snapshot
	until := repoKeptUntil(res, locked).Format("2006-01-02")
	switch {
	case res.Decision.Known && res.Decision.Locked && res.Decision.KeptUntil.After(res.Decision.LockUntil):
		// Locked for a shorter time than it is kept: the lock is not what
		// capped it, so the line below does not apply.
		fmt.Fprintf(out, "%s Snapshot %s complete. Locked until %s, kept until %s.\n", label, snap.SnapshotID, until,
			res.Decision.KeptUntil.UTC().Format("2006-01-02"))
		return
	case res.Decision.Known && res.Decision.Kept && !res.Decision.Locked:
		fmt.Fprintf(out, "%s Snapshot %s complete. Kept until %s, not locked: this project locks %s and the weekly and monthly copies.\n",
			label, snap.SnapshotID, until, slotFirstWords(res.Decision.Slot))
	case res.Decision.Known && res.Decision.Scheduled:
		fmt.Fprintf(out, "%s Snapshot %s complete. Locked until %s (%s).\n", label, snap.SnapshotID, until, slotCopyWords(res.Decision.Slot))
	case res.Decision.Known && !res.Decision.Locked:
		// Unlocked and deleted at a time the remote server set, a trial's
		// end: the hour matters as much as the day.
		fmt.Fprintf(out, "%s Snapshot %s complete. Kept until %s, not locked.\n", label, snap.SnapshotID,
			res.Decision.KeptUntil.UTC().Format("2006-01-02 15:04 UTC"))
		return
	case !locked:
		fmt.Fprintf(out, "%s Snapshot %s complete. Kept until %s, not locked: this storage has no Object Lock.\n", label, snap.SnapshotID, until)
	case res.Class == format.ClassOpening && res.Epoch.OpeningTier == format.TierMonthly:
		fmt.Fprintf(out, "%s Snapshot %s complete. Locked until %s: the month's first backup is kept as its monthly copy. Later backups follow the surface's retention.\n",
			label, snap.SnapshotID, until)
	default:
		fmt.Fprintf(out, "%s Snapshot %s complete. Locked until %s.\n", label, snap.SnapshotID, until)
	}
	// A capped lock is said once, as the reason, not as a second date: "Kept
	// until 2026-10-19, not 2027-01-04" named a date nobody chose on a
	// trial's first backup (ADR-0041 ends a trial's hosted locks with the
	// trial, which is what capped it).
	// Only when the date shown moved: the epoch's lock trims a planned date
	// by seconds too, and the line then explained a cap nobody could see.
	if res.Capped && res.Planned.UTC().Format("2006-01-02") != until {
		fmt.Fprintf(out, "%s That date is capped: a backup is locked no longer than the objects it is built from, and no longer than a trial runs.\n", label)
	}
}

// slotStart is the UTC hour a slot of several hours starts at, such as
// "18:00" for "2026-10-12T18", or "" for a slot of a whole day.
func slotStart(slot string) string {
	i := strings.IndexByte(slot, 'T')
	if i < 0 || slot[i+1:] == "00" || len(slot[i+1:]) != 2 {
		return ""
	}
	return slot[i+1:] + ":00"
}

// slotFirstWords names the backup a project that locks its kept copies
// locks in this run's slot.
func slotFirstWords(slot string) string {
	if h := slotStart(slot); h != "" {
		return "the first backup from " + h + " UTC"
	}
	return "the day's first backup"
}

// slotCopyWords names the locked copy this run is.
func slotCopyWords(slot string) string {
	if h := slotStart(slot); h != "" {
		return "the first backup from " + h + " UTC"
	}
	return "daily copy"
}

// repoSnapshot is a repository snapshot found in storage.
type repoSnapshot struct {
	Backend   sink.Backend
	Epoch     sink.EpochInfo
	SurfaceID string
	Meta      *model.SnapshotMetadata
	// StorageCfg is the storage the snapshot was found in, which keeps the
	// erasure record it names; unset when the finder was handed a backend.
	StorageCfg *config.StorageConfig
}

// lister is a backend that can enumerate its surfaces.
type lister interface {
	Surfaces(ctx context.Context) ([]string, error)
}

// epochLister is a backend that lists every surface's epochs in one call.
type epochLister interface {
	AllEpochs(ctx context.Context) (map[string][]sink.EpochInfo, error)
}

// prefetcher is a backend that prepares many reads in one request.
type prefetcher interface {
	Prefetch(ctx context.Context, keys []string) error
}

// readsAtOnce bounds the reads of one listing in flight: hosted storage is
// a request to the remote server and one to the bucket per object, so
// sequential reads cost a round trip each.
const readsAtOnce = 8

// eachAtOnce runs fn for 0..n-1, at most limit at a time, and returns the
// error of the lowest index that failed, as a loop would have.
func eachAtOnce(ctx context.Context, n, limit int, fn func(ctx context.Context, i int) error) error {
	errs := make([]error, n)
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			errs[i] = ctx.Err()
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int) {
			defer func() { <-sem; wg.Done() }()
			errs[i] = fn(ctx, i)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// repoEpochs is every surface in b and its epochs. Hosted storage answers in
// one listing; it was asked once for the surfaces and again for each one.
func repoEpochs(ctx context.Context, b sink.Backend) ([]string, map[string][]sink.EpochInfo, error) {
	if al, ok := b.(epochLister); ok {
		m, err := al.AllEpochs(ctx)
		if err != nil {
			return nil, nil, err
		}
		surfaces := make([]string, 0, len(m))
		for s := range m {
			surfaces = append(surfaces, s)
		}
		sort.Strings(surfaces)
		return surfaces, m, nil
	}
	l, ok := b.(lister)
	if !ok {
		return nil, nil, nil
	}
	surfaces, err := l.Surfaces(ctx)
	if err != nil {
		return nil, nil, err
	}
	m := make(map[string][]sink.EpochInfo, len(surfaces))
	for _, s := range surfaces {
		es, err := b.Epochs(ctx, s)
		if err != nil {
			return nil, nil, err
		}
		m[s] = es
	}
	return surfaces, m, nil
}

// findRepoSnapshot looks for snapshotID among the repositories in storage.
// It returns nil, nil when there is none of that id. epochHint, the epoch
// the remote server recorded, is tried first: every other guess at an epoch
// is a read of an object that is not there, which on hosted storage is a
// signing request the remote server answers with 404.
func findRepoSnapshot(ctx context.Context, b sink.Backend, snapshotID, epochHint string) (*repoSnapshot, error) {
	if sink.ValidSnapshotName(snapshotID) != nil {
		return nil, nil
	}
	surfaces, epochs, err := repoEpochs(ctx, b)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		surface string
		e       sink.EpochInfo
	}
	var hinted, rest []candidate
	for _, s := range surfaces {
		for _, e := range epochs[s] {
			if epochHint != "" && e.Epoch.EpochID == epochHint {
				hinted = append(hinted, candidate{s, e})
			} else {
				rest = append(rest, candidate{s, e})
			}
		}
	}
	for _, cand := range append(hinted, rest...) {
		key, _ := sink.ObjectKey(cand.e.Prefix, sink.KindMeta, snapshotID)
		body, err := b.Get(ctx, key)
		if errors.Is(err, sink.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var m model.SnapshotMetadata
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, fmt.Errorf("the sidecar of %s does not parse: %w", snapshotID, err)
		}
		return &repoSnapshot{Backend: b, Epoch: cand.e, SurfaceID: cand.surface, Meta: &m}, nil
	}
	return nil, nil
}

// repoSnapshotIDs lists every repository snapshot in storage by its listing
// alone, without reading a sidecar, in surface and epoch order.
func repoSnapshotIDs(ctx context.Context, b sink.Backend) ([]repoSnapshot, []string, error) {
	surfaces, epochs, err := repoEpochs(ctx, b)
	if err != nil {
		return nil, nil, err
	}
	return repoSnapshotIDsIn(ctx, b, surfaces, epochs)
}

// repoSnapshotIDsIn is repoSnapshotIDs for the epochs given.
func repoSnapshotIDsIn(ctx context.Context, b sink.Backend, surfaces []string, epochs map[string][]sink.EpochInfo) ([]repoSnapshot, []string, error) {
	type epochOf struct {
		surface string
		e       sink.EpochInfo
	}
	var all []epochOf
	for _, s := range surfaces {
		for _, e := range epochs[s] {
			all = append(all, epochOf{s, e})
		}
	}
	ids := make([][]string, len(all))
	if err := eachAtOnce(ctx, len(all), readsAtOnce, func(ctx context.Context, i int) error {
		var err error
		ids[i], err = check.Snapshots(ctx, b, all[i].e)
		return err
	}); err != nil {
		return nil, nil, err
	}
	var out []repoSnapshot
	var snapIDs []string
	for i, eo := range all {
		for _, id := range ids[i] {
			out = append(out, repoSnapshot{Backend: b, Epoch: eo.e, SurfaceID: eo.surface})
			snapIDs = append(snapIDs, id)
		}
	}
	return out, snapIDs, nil
}

// repoSnapshots lists every repository snapshot in storage with its sidecar.
// The sidecars are signed in one request where the backend can, and read
// readsAtOnce at a time: read one by one, 14 of them took doctor's whole
// 10 seconds from a host far from the bucket.
func repoSnapshots(ctx context.Context, b sink.Backend) ([]repoSnapshot, error) {
	return repoSnapshotsKnown(ctx, b, nil)
}

// repoSnapshotsKnown is repoSnapshots that reads a sidecar only for the
// snapshots known does not describe. list passes the remote server's record:
// reading every sidecar of an organization's hosted storage was one object
// per snapshot, thousands of them, for rows the record already had.
func repoSnapshotsKnown(ctx context.Context, b sink.Backend, known func(id string) *model.SnapshotMetadata) ([]repoSnapshot, error) {
	out, ids, err := repoSnapshotIDs(ctx, b)
	if err != nil {
		return nil, err
	}
	if known == nil {
		return withSidecars(ctx, b, out, ids)
	}
	var rest []repoSnapshot
	var restIDs []string
	var at []int
	for i, id := range ids {
		if m := known(id); m != nil {
			out[i].Meta = m
			continue
		}
		rest, restIDs, at = append(rest, out[i]), append(restIDs, id), append(at, i)
	}
	if len(rest) == 0 {
		return out, nil
	}
	read, err := withSidecars(ctx, b, rest, restIDs)
	if err != nil {
		return nil, err
	}
	for j, i := range at {
		out[i] = read[j]
	}
	return out, nil
}

// surfaceRepoSnapshots is repoSnapshots for one surface's epochs.
func surfaceRepoSnapshots(ctx context.Context, b sink.Backend, surfaceID string, epochs []sink.EpochInfo) ([]repoSnapshot, error) {
	out, ids, err := repoSnapshotIDsIn(ctx, b, []string{surfaceID}, map[string][]sink.EpochInfo{surfaceID: epochs})
	if err != nil {
		return nil, err
	}
	return withSidecars(ctx, b, out, ids)
}

// withSidecars reads each listed snapshot's sidecar into its row.
func withSidecars(ctx context.Context, b sink.Backend, out []repoSnapshot, ids []string) ([]repoSnapshot, error) {
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i], _ = sink.ObjectKey(out[i].Epoch.Prefix, sink.KindMeta, id)
	}
	if p, ok := b.(prefetcher); ok && len(keys) > 0 {
		// A batch that fails leaves each read to ask on its own, and to
		// report its own error.
		_ = p.Prefetch(ctx, keys)
	}
	if err := eachAtOnce(ctx, len(keys), readsAtOnce, func(ctx context.Context, i int) error {
		body, err := b.Get(ctx, keys[i])
		if err != nil {
			return err
		}
		var m model.SnapshotMetadata
		if err := json.Unmarshal(body, &m); err != nil {
			return fmt.Errorf("the sidecar of %s does not parse: %w", ids[i], err)
		}
		out[i].Meta = &m
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// repoSnapshotCount counts the repository snapshots in storage from the
// listings, and reads the newest one's sidecar so a key that lists but
// cannot read still fails.
func repoSnapshotCount(ctx context.Context, storageCfg config.StorageConfig) (int, error) {
	bs, err := repoBackendsAll(ctx, storageCfg)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, b := range bs {
		rows, ids, err := repoSnapshotIDs(ctx, b)
		if err != nil {
			return n, fmt.Errorf("listing the repository in %s: %w", b.Describe(), err)
		}
		if len(ids) == 0 {
			continue
		}
		newest := len(ids) - 1
		for i := range ids {
			if ids[i] > ids[newest] {
				newest = i
			}
		}
		key, _ := sink.ObjectKey(rows[newest].Epoch.Prefix, sink.KindMeta, ids[newest])
		if _, err := b.Get(ctx, key); err != nil {
			return n, fmt.Errorf("reading %s in %s: %w", ids[newest], b.Describe(), err)
		}
		n += len(ids)
	}
	return n, nil
}

// restoreRepoSnapshot restores a repository snapshot, all of it or the paths
// selected. The content root recomputed from the snapshot's trees is held to
// the one recorded at backup time before anything is written, and every file
// to its SHA-256 in the tree before it takes its place.
func restoreRepoSnapshot(ctx context.Context, rs *repoSnapshot, privateKey, targetDir string, paths []string, salvage bool) error {
	ids, err := unseal.Identities(privateKey)
	if err != nil {
		return err
	}
	snapshotID := rs.Meta.SnapshotID
	r := read.Open(rs.Backend, rs.Epoch, ids)
	snap, err := r.Snapshot(ctx, snapshotID)
	if err != nil {
		return fmt.Errorf("reading snapshot %s: %w", snapshotID, err)
	}
	idx, err := r.LoadIndex(ctx, snap)
	if err != nil {
		return fmt.Errorf("reading snapshot %s: %w", snapshotID, err)
	}
	started := time.Now()
	root, _, err := r.ContentRoot(ctx, idx, snap)
	if err != nil {
		return fmt.Errorf("reading snapshot %s: %w", snapshotID, err)
	}
	if err := checkRepoContentRoot(ctx, rs.Meta, snapshotID, root); err != nil {
		return err
	}
	// A snapshot of one directory restores that directory's contents into
	// the target, as an archive of it does. One of several roots, or of /,
	// restores at its paths from /.
	base := ""
	if len(snap.Roots) == 1 && snap.Roots[0] != "/" {
		base = strings.TrimPrefix(snap.Roots[0], "/")
	}
	res, err := r.Restore(ctx, snap, idx, read.RestoreOptions{Target: targetDir, Paths: paths, Base: base, Salvage: salvage})
	if err != nil {
		if !salvage && repoDamageErr(err) {
			return fmt.Errorf("restore failed, and %s is as it was: %w\n   Run it again with --salvage to restore every file that verifies and list the rest", targetDir, err)
		}
		return fmt.Errorf("restore failed, and %s is as it was: %w", targetDir, err)
	}
	noteRestored(ctx, int(res.Dirs), res.Files+res.Symlinks)
	switch {
	case len(paths) > 0:
		fmt.Printf("   Restored %s, from the backup of %s, into %s.\n", strings.Join(paths, ", "), snap.Roots[0], targetDir)
	case base != "":
		fmt.Printf("   Restored the contents of %s into %s.\n", snap.Roots[0], targetDir)
	}
	elapsed := noteRestoreElapsed(ctx, started)
	if len(res.Damaged) > 0 {
		fmt.Printf("Restored %s %s (%s) from %s in %s. Each matched its SHA-256.\n", formatNumber(res.Files),
			pluralWord(res.Files, "file", "files"), formatBytes(res.Bytes), snapshotID, shortDuration(elapsed))
	} else {
		fmt.Printf("Restored %s %s (%s) from %s in %s. Every file matched its SHA-256.\n", formatNumber(res.Files),
			pluralWord(res.Files, "file", "files"), formatBytes(res.Bytes), snapshotID, shortDuration(elapsed))
	}
	if res.Symlinks > 0 || res.Dirs > 0 {
		fmt.Printf("   Also %d %s and %d %s.\n", res.Dirs, pluralWord(res.Dirs, "directory", "directories"), res.Symlinks, pluralWord(res.Symlinks, "symlink", "symlinks"))
	}
	fmt.Printf("   Destination:    %s\n", targetDir)
	printFileRestoreLimits(&dump.FileExtractionResult{OwnershipRestored: res.OwnershipRestored, OwnershipNote: res.OwnershipNote}, true)
	if n := len(res.Damaged); n > 0 {
		fmt.Fprintf(os.Stderr, "Error: %s %s could not be restored and %s left out of %s:\n", formatNumber(int64(n)),
			pluralWord(int64(n), "file", "files"), pluralWord(int64(n), "is", "are"), targetDir)
		for _, d := range res.Damaged {
			fmt.Fprintf(os.Stderr, "   %s: %s\n", d.Path, d.Reason)
		}
		fmt.Fprintf(os.Stderr, "   An earlier snapshot may still hold them: safegrd list, then restore --path with its id.\n")
		return classed(exitStorage, fmt.Errorf("the restore of %s is incomplete: %d %s left out", snapshotID, n, pluralWord(int64(n), "file", "files")))
	}
	return nil
}

// repoDamageErr reports whether a restore stopped on what storage gave it
// (a pack missing, short or altered; a blob no index names), which a
// salvage restore goes past, rather than on this host.
func repoDamageErr(err error) bool {
	msg := err.Error()
	for _, m := range []string{"is in no index", "does not authenticate", "is shorter than its index", "pack ", "SHA-256 is"} {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// checkRepoContentRoot holds a repository snapshot's content root to the one
// recorded at backup time: the remote server's record when it can be asked,
// the sidecar when not.
func checkRepoContentRoot(ctx context.Context, meta *model.SnapshotMetadata, snapshotID, root string) error {
	expected, source := meta.Sha256Checksum, "sidecar"
	rec, why := runner.RecordedDigests(ctx, cfg.ServerURL, cfg.ServerToken, snapshotID)
	if rec != nil {
		expected, source = rec.Sha256Checksum, "remote server's record"
	}
	switch {
	case expected == "":
		return fmt.Errorf("no content root is recorded for %s (%s), so nothing proves it is what was backed up; nothing was restored", snapshotID, why)
	case root != expected:
		return fmt.Errorf("snapshot %s has content root %s, the %s says %s: it is not the snapshot that was backed up; nothing was restored", snapshotID, root, source, expected)
	case rec == nil:
		fmt.Fprintf(os.Stderr, "Warning: content root checked against the sidecar only: %s.\n"+
			"    It was not compared with SafeGrd's record from backup time; run this on an enrolled host to compare.\n", why)
	default:
		if meta.Sha256Checksum != rec.Sha256Checksum {
			return fmt.Errorf("the sidecar of %s records content root %s, the remote server %s: the sidecar was changed; nothing was restored", snapshotID, meta.Sha256Checksum, rec.Sha256Checksum)
		}
		fmt.Println("   Content root:   matches the remote server's record from backup time")
	}
	return nil
}

// verifyRepoSnapshot runs the repository drill on one snapshot and prints it
// the way verify prints every drill.
func verifyRepoSnapshot(ctx context.Context, rs *repoSnapshot, privateKey string) error {
	verifier := runner.NewVerifier(nil, cfg.ServerURL)
	if cfg.ServerToken != "" {
		verifier.SetServerToken(cfg.ServerToken)
	}
	how := "restoring every file"
	if runner.IsRepoWordPress(rs.Meta) {
		how = "reading the site back in memory"
	}
	if runner.IsRepoLaravel(rs.Meta) {
		how = "reading the app back in memory"
	}
	fmt.Printf("Verifying %s (epoch %s, %s): checking the packs, %s, recomputing the content root.\n",
		rs.Meta.SnapshotID, rs.Epoch.Epoch.EpochID, rs.SurfaceID, how)
	report, err := verifier.RunRepoDrill(ctx, runner.RepoDrill{Backend: rs.Backend, Epoch: rs.Epoch, Meta: rs.Meta,
		Scratch: drillScratch()}, privateKey)
	if err != nil {
		return err
	}
	noteDrillDamage(resolveStateDir("", cfg), rs.SurfaceID, rs, report)
	for _, a := range report.Assertions {
		status := assertionWord(a)
		fmt.Printf("   [%s] %s (Expected: %s, Actual: %s)\n", status, a.Name, a.Expected, a.Actual)
	}
	if report.Status != model.VerificationStatusPassed {
		return fmt.Errorf("verification of %s failed: %s", rs.Meta.SnapshotID, report.ErrorMessage)
	}
	if runner.IsRepoWordPress(rs.Meta) {
		fmt.Printf("Dry restore verified: %d tables, %s rows, every file and attachment, in %s\n", report.TablesRestored, formatNumber(report.RowsRestored),
			time.Duration(report.DurationMs*int64(time.Millisecond)).Round(time.Millisecond))
	} else if runner.IsRepoLaravel(rs.Meta) {
		fmt.Printf("Dry restore verified: %d tables, %s rows, every file, the APP_KEY and the migrations, in %s\n", report.TablesRestored, formatNumber(report.RowsRestored),
			time.Duration(report.DurationMs*int64(time.Millisecond)).Round(time.Millisecond))
	} else {
		fmt.Printf("Restore verified: %s files, %d directories, in %s\n", formatNumber(report.RowsRestored), report.TablesRestored,
			time.Duration(report.DurationMs*int64(time.Millisecond)).Round(time.Millisecond))
	}
	fmt.Printf("   Verification ID: %s\n", report.VerificationID)
	fmt.Printf("   Certificate:     %s\n", certificate(verifier, report))
	return nil
}

// drillScratch is where a drill restores to: under the state directory, so
// a large tree does not land in a small /tmp.
func drillScratch() string { return drillScratchIn(resolveStateDir("", cfg)) }

// localStoragePaths is the directory a local sink writes to, which a files
// backup of a tree that holds it must leave out.
func localStoragePaths(sc config.StorageConfig) []string {
	if sc.Type != config.StorageTypeLocal && sc.Type != "" {
		return nil
	}
	lp := sc.LocalPath
	if lp == "" {
		lp = "./safegrd-storage"
	}
	return []string{lp}
}

// stateDirOf is the state directory a config names, or the default.
func stateDirOf(c *config.CLIConfig) string { return resolveStateDir("", c) }

// drillScratchIn makes a fresh scratch directory under stateDir/drill.
func drillScratchIn(stateDir string) string {
	dir := filepath.Join(stateDir, "drill")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	d, err := os.MkdirTemp(dir, "restore-")
	if err != nil {
		return ""
	}
	return d
}

// repoBackendsAll opens the repository of every node filed under this
// storage: the host's own first, then each surface the daemon files under a
// node of its own, then any other a recovery machine may be looking for.
func repoBackendsAll(ctx context.Context, storageCfg config.StorageConfig) ([]sink.Backend, error) {
	// Hosted storage's bucket holds the whole organization; read every node.
	if hostedLayout(storageCfg) {
		return hostedLayoutRepos(ctx, storageCfg, "")
	}
	primary, err := repoBackend(ctx, cfg, storageCfg)
	if err != nil {
		return nil, err
	}
	out := []sink.Backend{primary}
	// Hosted storage answers for the whole organization at once.
	if h, ok := primary.(*hostedRepo); ok {
		h.allNodes = true
		return out, nil
	}
	d, ok := primary.(*sink.Direct)
	if !ok {
		return out, nil
	}
	base := storageCfg
	base.NodeID = ""
	bb, err := repoBackend(ctx, cfg, base)
	if err != nil {
		return out, nil
	}
	bd, ok := bb.(*sink.Direct)
	if !ok {
		return out, nil
	}
	ch, ok := bd.S.(sink.Children)
	if !ok {
		return out, nil
	}
	nodes, err := ch.Children(ctx, bd.S.Root())
	if err != nil {
		return nil, err
	}
	if names, _ := ch.Children(ctx, path.Join(bd.S.Root(), "repo")); len(names) > 0 && d.S.Root() != bd.S.Root() {
		out = append(out, bb)
	}
	for _, n := range nodes {
		if n == "repo" || n == strings.TrimSpace(storageCfg.NodeID) {
			continue
		}
		if names, _ := ch.Children(ctx, path.Join(bd.S.Root(), n, "repo")); len(names) == 0 {
			continue
		}
		nc := storageCfg
		nc.NodeID = n
		nb, err := repoBackend(ctx, cfg, nc)
		if err != nil {
			return nil, err
		}
		out = append(out, nb)
	}
	return out, nil
}

// locateRepoSnapshot finds snapshotID in any repository under this storage.
// The remote server's record names the epoch, when this host can ask it.
func locateRepoSnapshot(ctx context.Context, storageCfg config.StorageConfig, snapshotID string) (*repoSnapshot, error) {
	bs, err := repoBackendsAll(ctx, storageCfg)
	if err != nil {
		return nil, err
	}
	hint := recordedEpochID(ctx, cfg, snapshotID)
	for _, b := range bs {
		rs, err := findRepoSnapshot(ctx, b, snapshotID, hint)
		if rs != nil {
			rs.StorageCfg = &storageCfg
		}
		if err != nil || rs != nil {
			return rs, err
		}
	}
	return nil, nil
}
