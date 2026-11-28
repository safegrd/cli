package dump

import (
	"archive/tar"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/safegrd/cli/pkg/dbrole"
	"github.com/safegrd/cli/pkg/model"
)

// A Postgres snapshot is a tar archive, written and read strictly in order:
//
//	left-out.json     the tables the backup's role could not read, which the
//	                  snapshot does not hold; absent when it read every table
//	roles.sql         pg_dumpall --roles-only, cut to the roles the schema names
//	                  (roles.go); absent when the schema names none
//	pre-data.sql      pg_dump --section=pre-data: types, tables, functions, views,
//	                  with their owners and privileges
//	                  (schema.sql instead, when no usable pg_dump was on the host)
//	data/<s>/<t>.copy each table's rows as binary COPY, in chunks (copy_stream.go)
//	post-data.sql     pg_dump --section=post-data: indexes, constraints, triggers
//	sequences.sql     every sequence's position, read after the rows
//	manifest.json     the catalogue, with every table's exact row count
//
// The rows, the schema and the counts all come from one exported snapshot, so
// a database that is being written to while it is backed up still produces a
// manifest that matches its archive exactly. The manifest comes last because
// the counts are only known once the rows are copied. Readers must not depend
// on its position: older archives put it first.
const (
	entryPreData   = "pre-data.sql"
	entryPostData  = "post-data.sql"
	entrySequences = "sequences.sql"
	entrySchema    = "schema.sql" // the native extractor's output: older archives, and the fallback
	entryManifest  = "manifest.json"
	entryLeftOut   = "left-out.json"
)

// LeftOutTable is a table the backup's role could not read, so the snapshot
// holds neither its definition nor its rows.
type LeftOutTable struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
}

func (t LeftOutTable) String() string { return t.Schema + "." + t.Table }

// leftOutWarning names the tables a backup leaves out and what would include
// them.
func leftOutWarning(tables []LeftOutTable) string {
	names := make([]string, 0, 8)
	for i, t := range tables {
		if i == 8 {
			names = append(names, fmt.Sprintf("and %d more", len(tables)-8))
			break
		}
		names = append(names, t.String())
	}
	what := "1 table"
	if len(tables) > 1 {
		what = fmt.Sprintf("%d tables", len(tables))
	}
	return fmt.Sprintf("This backup's role cannot read %s, so the snapshot leaves them out: %s.\n"+
		"   To include them, grant the role USAGE on their schema and SELECT on them, or back up as a role that can read them.",
		what, strings.Join(names, ", "))
}

// SchemaSourceNative marks a snapshot whose schema was re-derived without
// pg_dump: it restores without foreign keys, views, triggers or enum types.
const SchemaSourceNative = "native"

// NativeDumper streams a Postgres database into a snapshot archive.
type NativeDumper struct {
	databaseURL string
	// Warn is told what a backup could not do properly and carried on without.
	// It prints to stderr unless replaced.
	Warn func(string)
	// Carry, when set, is asked once inside the backup's snapshot, after the
	// tables are listed and described and before any is read, which tables
	// to carry forward from an earlier backup instead of reading, keyed
	// schema.table, with the row count that backup recorded. Their rows are
	// not copied and they are marked Carried. filtered are the tables
	// row-level security filters for this role. An error is warned about
	// and every table is read.
	Carry func(ctx context.Context, tx pgx.Tx, meta *model.SnapshotMetadata, filtered map[string]int64, serverVersionNum int) (map[string]int64, error)
	// RolesWithoutPasswords leaves role passwords out of roles.sql. By
	// default they ride along, sealed with everything else, so a restored
	// role logs in as it did.
	RolesWithoutPasswords bool
	// Erasures, when set, goes into the manifest: where the surface's
	// erasure record is kept and what it covers.
	Erasures *model.ErasureRecord
	// Parallel, above 1, with Rows set, reads the tables' rows over that
	// many connections at once, each importing the backup's snapshot, and
	// hands each table's binary COPY stream to Rows instead of writing it
	// into the archive. Largest table first. An incremental run sets it;
	// an archive is one stream and reads one table at a time.
	Parallel int
	// Rows takes one table's rows: it calls copy with where to write them
	// and returns once they are stored. It may be called from several
	// goroutines at once.
	Rows func(ctx context.Context, schema, table string, copy func(w io.Writer) (int64, error)) error
	// ReadAtOnce is how many tables the last Dump read over several
	// connections at once; 0 when it read them in order.
	ReadAtOnce int
}

// NewNativeDumper creates a dumper for databaseURL.
func NewNativeDumper(databaseURL string) *NativeDumper {
	return &NativeDumper{databaseURL: databaseURL, Warn: func(msg string) {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", msg)
	}}
}

// userTablesQuery lists the tables a backup copies: ordinary tables in user
// schemas, not another session's temporary tables, and not tables an
// extension creates and fills itself (restoring those rows would collide with
// the ones CREATE EXTENSION puts back). The last column says whether the
// backup's role can read the table: Supabase's sign-in role sees auth.users
// in the catalogue and has no USAGE on auth, so pg_dump's LOCK TABLE and the
// COPY both refuse it. Partitioned parents are listed too, because pg_dump
// locks them: an unreadable one is left out with its partitions, and a
// readable one is skipped, its rows being its partitions'.
const userTablesQuery = `
	SELECT n.nspname, c.relname, pg_total_relation_size(c.oid),
	       has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT'),
	       c.relkind = 'p'
	FROM pg_class c
	JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE c.relkind IN ('r', 'p') AND c.relpersistence <> 't'
	  AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
	  AND NOT EXISTS (SELECT 1 FROM pg_depend d
	                  WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
	ORDER BY n.nspname, c.relname`

// rowSecurityQuery lists the tables row-level security filters for the role
// taking the backup, with the statistics collector's estimate of their live
// rows. A policy applies unless the role is a superuser or has BYPASSRLS, or
// owns the table (directly or through a role it inherits) and the table does
// not FORCE row-level security. pg_read_all_data does not bypass it, so a
// read-only backup role copies only the rows its policies let it see, and
// COPY says nothing about the rest.
const rowSecurityQuery = `
	SELECT n.nspname, c.relname, COALESCE(s.n_live_tup, 0)
	FROM pg_class c
	JOIN pg_namespace n ON n.oid = c.relnamespace
	LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
	WHERE c.relkind = 'r' AND c.relrowsecurity
	  AND NOT EXISTS (SELECT 1 FROM pg_roles r
	                  WHERE r.rolname = current_user AND (r.rolsuper OR r.rolbypassrls))
	  AND (c.relforcerowsecurity OR NOT pg_has_role(current_user, c.relowner, 'USAGE'))`

// unreadableSequenceCondition holds for a sequence in a schema the role
// cannot use, or owned by a table it cannot read. pg_dump reads a sequence's
// position even for the pre-data section, so these are excluded from it with
// their tables, and their positions are not recorded.
const unreadableSequenceCondition = `(NOT has_schema_privilege(n.oid, 'USAGE')
	  OR EXISTS (SELECT 1 FROM pg_depend d
	             JOIN pg_class t ON t.oid = d.refobjid
	             JOIN pg_namespace tn ON tn.oid = t.relnamespace
	             WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
	               AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
	               AND NOT (has_schema_privilege(tn.oid, 'USAGE') AND has_table_privilege(t.oid, 'SELECT'))))`

// sequencesQuery lists sequences in user schemas, those an extension owns
// aside, that meet cond.
func sequencesQuery(cond string) string {
	return `
	SELECT n.nspname, c.relname
	FROM pg_class c
	JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE c.relkind = 'S'
	  AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
	  AND NOT EXISTS (SELECT 1 FROM pg_depend d
	                  WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
	  AND ` + cond + `
	ORDER BY n.nspname, c.relname`
}

// sequencesWithoutSelectQuery lists the sequences a restore needs whose
// position the role cannot read (no SELECT on the sequence, though it reads
// the table that owns it), with the column that owns each, when one does, and
// its increment. A customer who grants SELECT on the tables and not on their
// sequences writes exactly this, and pg_dump refused the whole backup over it.
// has_sequence_privilege takes s.seqrelid, not c.oid: Postgres evaluates WHERE
// terms in any order, and on a plan that scans pg_class it ran before
// c.relkind = 'S' and refused the first index it met ("ix_realtime_subscription_entity"
// is not a sequence, SQLSTATE 42809). Every pg_sequence row is a sequence.
var sequencesWithoutSelectQuery = `
	SELECT n.nspname, c.relname, COALESCE(tn.nspname, ''), COALESCE(t.relname, ''), COALESCE(a.attname, ''), s.seqincrement
	FROM pg_class c
	JOIN pg_namespace n ON n.oid = c.relnamespace
	JOIN pg_sequence s ON s.seqrelid = c.oid
	LEFT JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = c.oid
	     AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
	LEFT JOIN pg_class t ON t.oid = d.refobjid
	LEFT JOIN pg_namespace tn ON tn.oid = t.relnamespace
	LEFT JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
	WHERE c.relkind = 'S'
	  AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
	  AND NOT EXISTS (SELECT 1 FROM pg_depend e
	                  WHERE e.classid = 'pg_class'::regclass AND e.objid = c.oid AND e.deptype = 'e')
	  AND NOT ` + unreadableSequenceCondition + `
	  AND NOT has_sequence_privilege(s.seqrelid, 'SELECT')
	ORDER BY n.nspname, c.relname`

// sequenceWithoutSelect is one row of sequencesWithoutSelectQuery.
type sequenceWithoutSelect struct {
	schema, name                 string
	ownerSchema, ownerTable, col string
	increment                    int64
}

func listSequencesWithoutSelect(ctx context.Context, tx pgx.Tx) (map[string]sequenceWithoutSelect, error) {
	rows, err := tx.Query(ctx, sequencesWithoutSelectQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to list sequences: %w", err)
	}
	defer rows.Close()
	out := map[string]sequenceWithoutSelect{}
	for rows.Next() {
		var s sequenceWithoutSelect
		if err := rows.Scan(&s.schema, &s.name, &s.ownerSchema, &s.ownerTable, &s.col, &s.increment); err != nil {
			return nil, err
		}
		out[s.schema+"."+s.name] = s
	}
	return out, rows.Err()
}

// userSequencesQuery lists the sequences whose positions a restore needs:
// not those in a schema the role cannot use, nor those owned by a table it
// cannot read, because the backup leaves those tables out.
var userSequencesQuery = sequencesQuery("NOT " + unreadableSequenceCondition)

// Dump streams a complete snapshot archive of the database into dst.
func (d *NativeDumper) Dump(ctx context.Context, databaseName string, dst io.Writer) (*model.SnapshotMetadata, error) {
	// When the snapshot was taken. The file and mail collectors always set it;
	// the database engines did not, so every database meta.json carried the
	// zero time and the remote server ordered those snapshots as year 1.
	started := time.Now().UTC()
	startTime := time.Now()

	conn, err := connectPostgres(ctx, d.databaseURL)
	if err != nil {
		return nil, fmt.Errorf("could not connect to the database: %w", err)
	}
	defer conn.Close(context.Background())
	if err := refuseTransactionPooler(ctx, conn, d.databaseURL); err != nil {
		return nil, err
	}

	// Supabase's sign-in hands out cli_login_<role>, a member of <role> that
	// does not inherit its privileges: Supabase's own CLI dumps with
	// pg_dump --role postgres. Take the role when the set works, so auth and
	// storage are backed up; when it does not, the backup goes on as the
	// session user and leaves out what that user cannot read.
	asRole := dbrole.TakeLoginRole(ctx, conn)

	// One snapshot for everything: the table list, the schema pg_dump reads,
	// the rows, and so the counts.
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("failed to start the snapshot transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	meta := &model.SnapshotMetadata{DatabaseName: databaseName, SurfaceType: model.SurfaceTypePostgres, CreatedAt: started}
	var serverVersionNum int
	var currentDB string
	if err := tx.QueryRow(ctx, "SELECT version(), current_setting('server_version_num')::int, current_database()").Scan(&meta.PostgresVersion, &serverVersionNum, &currentDB); err != nil {
		return nil, fmt.Errorf("failed to read the server version: %w", err)
	}
	if meta.DatabaseName == "" {
		meta.DatabaseName = currentDB
	}
	meta.PostgresVersion = strings.TrimSpace(meta.PostgresVersion)
	if meta.Replica, err = replicaRead(ctx, tx); err != nil {
		return nil, err
	}
	// Settings on the database itself (a search_path, a timezone) are in
	// no pg_dump section: an application that relied on one met another
	// after a restore. The catalogue is readable by any role.
	if meta.DatabaseSettings, err = queryStrings(ctx, tx, `SELECT unnest(setconfig) FROM pg_db_role_setting
		WHERE setrole = 0 AND setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()) ORDER BY 1`); err != nil {
		return nil, fmt.Errorf("failed to read the database's settings: %w", err)
	}
	rs, err := tx.Query(ctx, `SELECT r.rolname, unnest(s.setconfig) FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole
		WHERE s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()) ORDER BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("failed to read the database's role settings: %w", err)
	}
	for rs.Next() {
		var rset model.RoleSetting
		if err := rs.Scan(&rset.Role, &rset.Setting); err != nil {
			rs.Close()
			return nil, fmt.Errorf("failed to read the database's role settings: %w", err)
		}
		meta.RoleSettings = append(meta.RoleSettings, rset)
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("failed to read the database's role settings: %w", err)
	}
	// Privileges on the database itself, when they are not the default
	// (NULL is the default: every role may connect). The owner's own are
	// implicit and left out.
	grants, err := tx.Query(ctx, `SELECT coalesce(r.rolname, 'PUBLIC'), a.privilege_type, a.is_grantable
		FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a LEFT JOIN pg_roles r ON r.oid = a.grantee
		WHERE d.datname = current_database() AND a.grantee <> d.datdba ORDER BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("failed to read the database's privileges: %w", err)
	}
	var explicitACL bool
	for grants.Next() {
		var g model.DatabaseGrant
		if err := grants.Scan(&g.Role, &g.Privilege, &g.Grantable); err != nil {
			grants.Close()
			return nil, fmt.Errorf("failed to read the database's privileges: %w", err)
		}
		meta.DatabaseGrants = append(meta.DatabaseGrants, g)
	}
	grants.Close()
	if err := grants.Err(); err != nil {
		return nil, fmt.Errorf("failed to read the database's privileges: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT datacl IS NOT NULL FROM pg_database WHERE datname = current_database()`).Scan(&explicitACL); err != nil {
		return nil, fmt.Errorf("failed to read the database's privileges: %w", err)
	}
	if explicitACL && len(meta.DatabaseGrants) == 0 {
		// Only the owner may connect: recorded as no grant at all, which a
		// restore must still apply by revoking the default.
		meta.DatabaseGrants = []model.DatabaseGrant{{Role: "", Privilege: "NONE"}}
	}
	if meta.Extensions, err = queryStrings(ctx, tx, "SELECT extname FROM pg_extension WHERE extname <> 'plpgsql' ORDER BY extname"); err != nil {
		return nil, fmt.Errorf("failed to list extensions: %w", err)
	}
	rows, err := tx.Query(ctx, userTablesQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to list tables: %w", err)
	}
	var leftOut []LeftOutTable
	for rows.Next() {
		var t model.TableStat
		var readable, partitioned bool
		if err := rows.Scan(&t.Schema, &t.TableName, &t.SizeBytes, &readable, &partitioned); err != nil {
			rows.Close()
			return nil, err
		}
		if !readable {
			leftOut = append(leftOut, LeftOutTable{Schema: t.Schema, Table: t.TableName})
			continue
		}
		if partitioned {
			meta.PartitionedTables = append(meta.PartitionedTables, t.Schema+"."+t.TableName)
			continue
		}
		meta.TableStats = append(meta.TableStats, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list tables: %w", err)
	}
	if len(leftOut) > 0 {
		d.Warn(leftOutWarning(leftOut))
	}

	// What a backup records beyond its rows, which a one-table restore checks
	// against and two backups are ordered by. A server that will
	// not describe its tables still gets its backup, and is told.
	if _, err := tx.Exec(ctx, "SAVEPOINT safegrd_describe"); err == nil {
		if err := describeTables(ctx, tx, serverVersionNum, meta.TableStats); err != nil {
			rollbackSavepoint(ctx, tx, "safegrd_describe")
			for i := range meta.TableStats {
				t := &meta.TableStats[i]
				t.SchemaHash, t.OwnedSequences, t.References, t.Columns = "", nil, nil, nil
			}
			d.Warn(fmt.Sprintf("%v. The backup goes on without each table's schema hash, columns, owned sequences and foreign key targets.", err))
		} else {
			_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT safegrd_describe")
		}
	}
	// Each table's newest row and a hash of its first rows, which Threat
	// Shield compares between backups. A backup that cannot read them still
	// runs, and says so.
	if _, err := tx.Exec(ctx, "SAVEPOINT safegrd_freshness"); err == nil {
		if err := describeFreshness(ctx, tx, meta.TableStats); err != nil {
			rollbackSavepoint(ctx, tx, "safegrd_freshness")
			for i := range meta.TableStats {
				t := &meta.TableStats[i]
				t.FreshnessColumn, t.FreshnessMax, t.SampleHash = "", "", ""
			}
			d.Warn(fmt.Sprintf("%v. The backup goes on without each table's newest row and sample hash.", err))
		} else {
			_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT safegrd_freshness")
		}
	}
	cronJobs, err := readCronJobs(ctx, tx, currentDB)
	if err != nil {
		d.Warn(err.Error())
	}
	meta.CronJobs = len(cronJobs)
	meta.SourceSnapshot, meta.SourceLSN = runIdentity(ctx, tx, serverVersionNum)
	if meta.SourceSnapshot == "" {
		d.Warn("The server did not report the snapshot this backup reads under, so the backup records none.")
	}

	filtered, err := rowSecurityTables(ctx, tx)
	if err != nil {
		return nil, err
	}

	var carry map[string]int64
	if d.Carry != nil {
		if _, err := tx.Exec(ctx, "SAVEPOINT safegrd_carry"); err == nil {
			if carry, err = d.Carry(ctx, tx, meta, filtered, serverVersionNum); err != nil {
				rollbackSavepoint(ctx, tx, "safegrd_carry")
				carry = nil
				d.Warn(fmt.Sprintf("The change log could not be read (%v). Every table is read.", err))
			} else {
				_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT safegrd_carry")
			}
		}
	}

	tw := tar.NewWriter(dst)
	if len(leftOut) > 0 {
		data, err := json.Marshal(leftOut)
		if err != nil {
			return nil, err
		}
		if err := writeTarEntry(tw, entryLeftOut, data); err != nil {
			return nil, err
		}
	}

	// The schema, from pg_dump under our snapshot when there is one that can
	// dump this server. Without one the backup still runs, because the rows
	// are the part that cannot be recreated, and it says what it lost.
	var postData []byte
	noSelect, err := listSequencesWithoutSelect(ctx, tx)
	if err != nil {
		return nil, err
	}
	pgDump, findErr := FindPgDump(ctx, serverVersionNum/10000)
	if findErr == nil {
		var snapshot string
		if err := tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snapshot); err != nil {
			return nil, fmt.Errorf("failed to export the snapshot for pg_dump: %w", err)
		}
		var pgDumpArgs []string
		if asRole != "" {
			pgDumpArgs = append(pgDumpArgs, "--role="+asRole)
		}
		// pg_dump reads every sequence's position, even for pre-data. One
		// the role cannot read is left out of that, and its position is
		// taken below from the column it numbers.
		for _, sq := range noSelect {
			pgDumpArgs = append(pgDumpArgs, "--exclude-table-data="+pgx.Identifier{sq.schema, sq.name}.Sanitize())
		}
		var readers leftOutReaders
		if len(leftOut) > 0 {
			seqs, err := queryNames(ctx, tx, sequencesQuery(unreadableSequenceCondition))
			if err != nil {
				return nil, fmt.Errorf("failed to list sequences: %w", err)
			}
			// A view or a policy that reads a left-out table stops a restore
			// that does not have the table, so they are left out with it.
			if readers, err = findLeftOutReaders(ctx, tx, leftOut); err != nil {
				return nil, err
			}
			for _, t := range append(append(leftOut, seqs...), readers.views...) {
				pgDumpArgs = append(pgDumpArgs, "--exclude-table="+pgx.Identifier{t.Schema, t.Table}.Sanitize())
			}
		}
		// -B: pg_dump 16 and older put a lo_create and an owner for every
		// large object in pre-data, which collides with the restore's own
		// (large_objects.go). -B means the same from pg_dump 10 to 18.
		preData, err := pgDump.Section(ctx, d.databaseURL, snapshot, "pre-data", append(pgDumpArgs, "-B")...)
		if err != nil {
			return nil, err
		}
		preData = []byte(StripInternalAttOptions(string(preData)))
		if postData, err = pgDump.Section(ctx, d.databaseURL, snapshot, "post-data", pgDumpArgs...); err != nil {
			return nil, err
		}
		postData = dropPolicies(postData, readers.policies)
		if msg := readers.warning(); msg != "" {
			d.Warn(msg)
		}
		// The roles the schema names, before the schema, so a restore meets
		// them first. A backup that cannot read them still runs, and says
		// what its restore will need.
		if meta.RolesNamed = namedRoles(preData, postData); len(meta.RolesNamed) > 0 {
			rolesSQL, source, warn := d.rolesEntry(ctx, pgDump, meta.RolesNamed)
			if warn != "" {
				d.Warn(warn)
			}
			if rolesSQL != nil {
				if err := writeTarEntry(tw, entryRoles, rolesSQL); err != nil {
					return nil, err
				}
				meta.RolesSource = source
			}
		}
		if err := writeTarEntry(tw, entryPreData, preData); err != nil {
			return nil, err
		}
		meta.SchemaSource = SchemaSourcePgDump + " " + pgDump.Version
	} else {
		d.Warn(fmt.Sprintf("The schema of %s was captured WITHOUT pg_dump: %v.\n"+
			"   The rows are backed up in full, but a restore of this snapshot will be missing foreign keys,\n"+
			"   views, triggers, functions and enum types, and its Fire Drill will fail until pg_dump is installed.", databaseName, findErr))
		stdDB, err := sql.Open("pgx", d.databaseURL)
		if err != nil {
			return nil, err
		}
		ddl, err := NewSchemaExtractor(stdDB).ExtractDDL(ctx)
		stdDB.Close()
		if err != nil {
			return nil, fmt.Errorf("schema extraction failed: %w", err)
		}
		if err := writeTarEntry(tw, entrySchema, []byte(ddl)); err != nil {
			return nil, err
		}
		meta.SchemaSource = SchemaSourceNative
	}

	// The rows. The count is the one COPY reports, inside the snapshot, so it
	// is exact: an estimate here made every drill of a busy table a coin toss.
	pgConn := conn.PgConn()
	if d.Parallel > 1 && d.Rows != nil {
		if err := d.readRowsParallel(ctx, tx, meta, carry); err != nil {
			return nil, err
		}
	}
	for i := range meta.TableStats {
		if d.Parallel > 1 && d.Rows != nil {
			break
		}
		t := &meta.TableStats[i]
		if n, ok := carry[t.Schema+"."+t.TableName]; ok {
			t.RowCount, t.Carried = n, true
			continue
		}
		cw := newChunkWriter(tw, t.Schema, t.TableName)
		tag, err := pgConn.CopyTo(ctx, cw, "COPY "+pgx.Identifier{t.Schema, t.TableName}.Sanitize()+" TO STDOUT (FORMAT binary)")
		if err != nil {
			if words := damagedPage(t.Schema, t.TableName, err); words != nil {
				return nil, words
			}
			return nil, fmt.Errorf("failed to copy %s.%s: %w", t.Schema, t.TableName, err)
		}
		if err := cw.Close(); err != nil {
			return nil, fmt.Errorf("failed to write %s.%s to the archive: %w", t.Schema, t.TableName, err)
		}
		t.RowCount = tag.RowsAffected()
	}
	if msg := markRowSecurity(meta.TableStats, filtered); msg != "" {
		d.Warn(fmt.Sprintf("Row-level security hid rows of %s from this backup's role:\n%s"+
			"   Those tables are backed up with only the rows the role could see. Back up as the tables'\n"+
			"   owner or a role with BYPASSRLS (ALTER ROLE ... BYPASSRLS) to capture every row.", databaseName, msg))
	}

	// Large objects, after the rows and before post-data, read under the
	// same snapshot (large_objects.go).
	if err := dumpLargeObjects(ctx, tx, tw, meta, d.Warn); err != nil {
		return nil, err
	}

	if postData != nil {
		if err := writeTarEntry(tw, entryPostData, postData); err != nil {
			return nil, err
		}
	}

	// Sequences are not transactional, so reading them now, after the rows,
	// gives a position at or past every id that was copied.
	seqSQL, derived, err := sequencePositions(ctx, tx, noSelect)
	if err != nil {
		return nil, err
	}
	if len(derived) > 0 {
		d.Warn(fmt.Sprintf("This backup's role cannot read the position of %s, so each is restored to just past the largest value of the column it numbers.\n"+
			"   Grant the role SELECT on them (GRANT SELECT ON ALL SEQUENCES IN SCHEMA ...) to record the position itself.", strings.Join(derived, ", ")))
	}
	if err := writeTarEntry(tw, entrySequences, seqSQL); err != nil {
		return nil, err
	}
	meta.Erasures = d.Erasures
	if len(cronJobs) > 0 {
		data, err := json.Marshal(cronJobs)
		if err != nil {
			return nil, err
		}
		if err := writeTarEntry(tw, entryCronJobs, data); err != nil {
			return nil, err
		}
	}

	if err := finishArchive(tw, meta, startTime); err != nil {
		return nil, err
	}
	return meta, nil
}

// rolesEntry is roles.sql for the roles named, how it was taken, and a
// warning when something was not: no pg_dumpall, a role the dump lacks, or
// passwords the backup role may not read.
func (d *NativeDumper) rolesEntry(ctx context.Context, pgDump *PgDump, named []string) (sql []byte, source, warn string) {
	all, passwords, err := pgDump.Roles(ctx, d.databaseURL, !d.RolesWithoutPasswords)
	if err != nil {
		return nil, "", fmt.Sprintf("The roles this schema names (%s) were not backed up: %v.\n"+
			"   A restore into a cluster that lacks them fails until they are created there first.", strings.Join(named, ", "), err)
	}
	sql, missing := parseRolesSQL(all).only(named)
	source = "pg_dumpall " + pgDump.Version
	if !passwords {
		source += ", no passwords"
		if !d.RolesWithoutPasswords {
			warn = "The backup role may not read role passwords (pg_authid), so the roles this schema names are backed up without them.\n" +
				"   A restore creates them without a password; set one after the restore, or back up as a superuser."
		}
	}
	if len(missing) > 0 {
		warn = strings.TrimSpace(warn + fmt.Sprintf("\nThe schema names roles the cluster does not list: %s. A restore has to create them first.", strings.Join(missing, ", ")))
	}
	return sql, source, warn
}

// rowSecurityTables returns the live-row estimate of each table row-level
// security filters for this role, keyed "schema.table".
func rowSecurityTables(ctx context.Context, tx pgx.Tx) (map[string]int64, error) {
	rows, err := tx.Query(ctx, rowSecurityQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to list tables under row-level security: %w", err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var schema, name string
		var live int64
		if err := rows.Scan(&schema, &name, &live); err != nil {
			return nil, err
		}
		out[schema+"."+name] = live
	}
	return out, rows.Err()
}

// markRowSecurity flags each table row-level security filtered and returns
// one line per table for the warning, or "" when none was. Every such table is
// flagged, whatever its count: the role cannot tell how many rows it was not
// shown. The statistics collector's estimate is printed beside the count when
// it is larger, as a hint of how much is missing.
func markRowSecurity(stats []model.TableStat, filtered map[string]int64) string {
	var b strings.Builder
	for i := range stats {
		t := &stats[i]
		live, ok := filtered[t.Schema+"."+t.TableName]
		if !ok {
			continue
		}
		t.RowSecurity = true
		fmt.Fprintf(&b, "     %s.%s: %d rows copied", t.Schema, t.TableName, t.RowCount)
		if live > t.RowCount {
			fmt.Fprintf(&b, ", about %d in the table", live)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// sequencePositions writes a setval for every user sequence, as SQL. A
// sequence in noSelect, which the role cannot read, is set from the largest
// value of the column it numbers, read in the same snapshot as the rows; its
// name is returned in derived.
func sequencePositions(ctx context.Context, tx pgx.Tx, noSelect map[string]sequenceWithoutSelect) (out []byte, derived []string, err error) {
	rows, err := tx.Query(ctx, userSequencesQuery)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list sequences: %w", err)
	}
	type seq struct{ schema, name string }
	var seqs []seq
	for rows.Next() {
		var s seq
		if err := rows.Scan(&s.schema, &s.name); err != nil {
			rows.Close()
			return nil, nil, err
		}
		seqs = append(seqs, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var b strings.Builder
	b.WriteString("-- Sequence positions, read after the rows were copied.\n")
	for _, s := range seqs {
		ident := pgx.Identifier{s.schema, s.name}.Sanitize()
		if ns, ok := noSelect[s.schema+"."+s.name]; ok {
			// A restore that starts a sequence over hands out ids that are
			// already taken, so one with no column to read the position
			// from fails the backup, and says what to grant.
			if ns.col == "" || ns.increment <= 0 {
				return nil, nil, fmt.Errorf("this backup's role cannot read sequence %s.%s, and no column it numbers upward gives its position: "+
					"grant the role SELECT on it (GRANT SELECT ON SEQUENCE %s TO <role>)", s.schema, s.name, ident)
			}
			var max *int64
			q := "SELECT max(" + pgx.Identifier{ns.col}.Sanitize() + ")::bigint FROM " + pgx.Identifier{ns.ownerSchema, ns.ownerTable}.Sanitize()
			if err := tx.QueryRow(ctx, q).Scan(&max); err != nil {
				return nil, nil, fmt.Errorf("failed to read the largest %s.%s.%s for sequence %s.%s: %w", ns.ownerSchema, ns.ownerTable, ns.col, s.schema, s.name, err)
			}
			derived = append(derived, s.schema+"."+s.name)
			if max == nil {
				// An empty table: the sequence starts where its definition says.
				continue
			}
			fmt.Fprintf(&b, "SELECT pg_catalog.setval(%s, %d, true);\n", quoteLiteral(ident), *max)
			continue
		}
		var last int64
		var called bool
		if err := tx.QueryRow(ctx, "SELECT last_value, is_called FROM "+ident).Scan(&last, &called); err != nil {
			// A restore that starts a sequence over hands out ids that are
			// already taken, so a sequence that cannot be read fails the backup.
			return nil, nil, fmt.Errorf("failed to read sequence %s.%s: %w", s.schema, s.name, err)
		}
		fmt.Fprintf(&b, "SELECT pg_catalog.setval(%s, %d, %t);\n", quoteLiteral(ident), last, called)
	}
	return []byte(b.String()), derived, nil
}

// leftOutReaders are the views and policies that read a left-out table, which
// the backup leaves out with it.
type leftOutReaders struct {
	views []LeftOutTable
	// policies are keyed as pg_dump names them in post-data: schema, then
	// "table policy".
	policies map[[2]string]bool
	// policyNames are the same, as a person reads them.
	policyNames []string
}

func (r leftOutReaders) warning() string {
	if len(r.views) == 0 && len(r.policyNames) == 0 {
		return ""
	}
	var parts []string
	if len(r.views) > 0 {
		names := make([]string, len(r.views))
		for i, v := range r.views {
			names[i] = v.String()
		}
		parts = append(parts, "views "+strings.Join(names, ", "))
	}
	if len(r.policyNames) > 0 {
		parts = append(parts, "row-level security policies "+strings.Join(r.policyNames, ", "))
	}
	return "These read a table the snapshot leaves out, so they are left out too: " + strings.Join(parts, "; ") + ".\n" +
		"   Row-level security stays on for their tables, so a restore lets a non-owner read less, not more."
}

// leftOutReadersQuery finds, by the catalogue's dependencies, the views and
// materialized views that read the named relations, then the views that read
// those, and the policies that read any of them on a table the backup keeps.
// The relations are named by schema and name, never cast to regclass: the
// lookup of a schema without USAGE refuses the cast.
const leftOutReadersQuery = `
	WITH RECURSIVE gone(oid) AS (
	    SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	    WHERE (n.nspname, c.relname) IN (SELECT * FROM unnest($1::text[], $2::text[]))
	), readers(oid) AS (
	    SELECT r.ev_class FROM pg_rewrite r
	    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
	    WHERE d.refclassid = 'pg_class'::regclass AND d.refobjid IN (SELECT oid FROM gone) AND r.ev_class <> d.refobjid
	  UNION
	    SELECT r.ev_class FROM pg_rewrite r
	    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
	    JOIN readers v ON v.oid = d.refobjid
	    WHERE d.refclassid = 'pg_class'::regclass AND r.ev_class <> d.refobjid
	)
	SELECT 'view', n.nspname, c.relname, ''
	FROM readers v JOIN pg_class c ON c.oid = v.oid JOIN pg_namespace n ON n.oid = c.relnamespace
	UNION ALL
	SELECT DISTINCT 'policy', n.nspname, t.relname, p.polname
	FROM pg_policy p
	JOIN pg_class t ON t.oid = p.polrelid
	JOIN pg_namespace n ON n.oid = t.relnamespace
	JOIN pg_depend d ON d.classid = 'pg_policy'::regclass AND d.objid = p.oid AND d.refclassid = 'pg_class'::regclass
	WHERE (d.refobjid IN (SELECT oid FROM gone) OR d.refobjid IN (SELECT oid FROM readers))
	  AND p.polrelid NOT IN (SELECT oid FROM gone)
	ORDER BY 1 DESC, 2, 3, 4`

func findLeftOutReaders(ctx context.Context, tx pgx.Tx, leftOut []LeftOutTable) (leftOutReaders, error) {
	schemas := make([]string, len(leftOut))
	names := make([]string, len(leftOut))
	for i, t := range leftOut {
		schemas[i], names[i] = t.Schema, t.Table
	}
	r := leftOutReaders{policies: map[[2]string]bool{}}
	rows, err := tx.Query(ctx, leftOutReadersQuery, schemas, names)
	if err != nil {
		return r, fmt.Errorf("failed to list what reads the left-out tables: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, schema, rel, policy string
		if err := rows.Scan(&kind, &schema, &rel, &policy); err != nil {
			return r, err
		}
		if kind == "view" {
			r.views = append(r.views, LeftOutTable{Schema: schema, Table: rel})
			continue
		}
		r.policies[[2]string{schema, rel + " " + policy}] = true
		r.policyNames = append(r.policyNames, pgx.Identifier{policy}.Sanitize()+" on "+schema+"."+rel)
	}
	return r, rows.Err()
}

// dropPolicies removes the named policies from a pg_dump post-data section,
// by the header pg_dump writes above each object.
func dropPolicies(sqlText []byte, policies map[[2]string]bool) []byte {
	if len(policies) == 0 {
		return sqlText
	}
	text := string(sqlText)
	matches := tocHeaderRe.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return sqlText
	}
	var b strings.Builder
	b.WriteString(text[:matches[0][0]])
	for i, m := range matches {
		end := len(text)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		if text[m[4]:m[5]] == "POLICY" && policies[[2]string{text[m[6]:m[7]], text[m[2]:m[3]]}] {
			continue
		}
		b.WriteString(text[m[0]:end])
	}
	return []byte(b.String())
}

// queryNames runs q, which selects a schema and a relation name.
func queryNames(ctx context.Context, tx pgx.Tx, q string) ([]LeftOutTable, error) {
	rows, err := tx.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LeftOutTable
	for rows.Next() {
		var t LeftOutTable
		if err := rows.Scan(&t.Schema, &t.Table); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func quoteLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func queryStrings(ctx context.Context, tx pgx.Tx, q string) ([]string, error) {
	rows, err := tx.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// NativeRestorer loads a snapshot archive into an empty database, or chosen
// schemas of it into a database that already has others.
type NativeRestorer struct {
	targetURL string
	// Schemas, when set, restores only these schemas: their objects and
	// their rows. DataOnlySchemas restores only the rows of these schemas,
	// into tables that already exist. With either set the target may hold
	// other tables: a managed database such as a Supabase project is never
	// empty, and its schemas are not the customer's to recreate.
	Schemas         map[string]bool
	DataOnlySchemas map[string]bool
	// NoOwner restores without ownership, privileges and default
	// privileges, as pg_restore --no-owner --no-acl would: every object
	// belongs to the restoring role. The roles roles.sql carries are still
	// created, because a policy names its roles and cannot be restored
	// without them.
	NoOwner bool
	// CreatedRoles are the roles the restore created on the target, in
	// order, because the schema names them and the target lacked them.
	CreatedRoles []string
	// SkippedOwnership are the ownership and privilege statements a
	// restoring role that is not a superuser could not run: an OWNER TO a
	// role it is not a member of, a privilege on an object it does not own.
	// Each is skipped under a savepoint and the objects belong to the
	// restoring role; Warn says so once.
	SkippedOwnership []string
	// Warn is told what the restore could not bring back. Stderr by default.
	Warn func(string)
	// DatabaseSettings applies the settings the source database carried
	// (ALTER DATABASE ... SET) to the target once the restore commits. The
	// restore command sets it; a drill does not, so a sandbox kept between
	// drills does not collect one snapshot's settings.
	DatabaseSettings bool
	// InTransaction, if set, runs on the restore's connection inside its
	// transaction, after the rows are loaded and counted and before
	// BeforeCommit: the erasure record's replay. An error rolls the whole
	// restore back.
	InTransaction func(ctx context.Context, conn *pgx.Conn) error
	// BeforeCommit, if set, runs after everything is loaded and before the
	// transaction commits; an error rolls the whole restore back. The caller
	// checks the stream's digest there, so a snapshot that fails it never
	// becomes a database.
	BeforeCommit func() error
	// Parallel, above 1, with ParallelTables, loads the tables' rows over
	// that many connections at once, once the schema is in and before the
	// indexes and constraints are built, as pg_restore -j does. The stream
	// then carries no rows. The restore is no longer one transaction: the
	// schema commits first, each table's rows commit as they load, and a
	// failure leaves what was loaded. A --schema restore stays sequential.
	Parallel       int
	ParallelTables []TableData
	// LoadedInParallel is set once the rows started loading over several
	// connections: from then on a failure leaves what was loaded.
	LoadedInParallel bool
	// CronJobsActive creates pg_cron's jobs as they were at backup time.
	// Unset, each is created turned off.
	CronJobsActive bool
	// CronJobs is what the restore did with each pg_cron job the archive
	// carried.
	CronJobs []CronJobResult
	// ChangeLogRemoved is set when the backup brought the change log
	// (changelog.go) and the restore dropped it: its trigger on every table
	// would go on logging each write, and only a backup with the change log
	// on clears the log. The manifest still lists safegrd's two tables;
	// WithoutChangeLog leaves them out.
	ChangeLogRemoved bool
}

// dropChangeLog removes the change log a backup brought with the database,
// inside the restore's transaction: the trigger on each table, the function
// and the two tables, by name, then the schema if nothing else is in it. A
// schema called safegrd that is not the change log is left alone, and so is
// a change log the restoring role cannot drop, which Warn names with the
// statement that removes it.
func (r *NativeRestorer) dropChangeLog(ctx context.Context, conn *pgx.Conn, exec func(what, sqlText string) error) error {
	var present bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('safegrd.changes') IS NOT NULL AND to_regclass('safegrd.consumers') IS NOT NULL
		AND to_regprocedure('safegrd.log_change()') IS NOT NULL`).Scan(&present); err != nil {
		return fmt.Errorf("checking for the change log: %w", err)
	}
	if !present {
		return nil
	}
	rows, err := conn.Query(ctx, `SELECT tgrelid::regclass::text FROM pg_trigger
		WHERE tgname = $1 AND tgfoid = 'safegrd.log_change()'::regprocedure ORDER BY 1`, changeLogTrigger)
	if err != nil {
		return fmt.Errorf("listing the change log's triggers: %w", err)
	}
	var drop strings.Builder
	for rows.Next() {
		var rel string
		if err := rows.Scan(&rel); err != nil {
			rows.Close()
			return fmt.Errorf("listing the change log's triggers: %w", err)
		}
		fmt.Fprintf(&drop, "DROP TRIGGER %s ON %s;\n", changeLogTrigger, rel)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("listing the change log's triggers: %w", err)
	}
	drop.WriteString("DROP FUNCTION safegrd.log_change();\nDROP TABLE safegrd.changes, safegrd.consumers;\n")
	if err := exec("saving", "SAVEPOINT safegrd_change_log"); err != nil {
		return err
	}
	if _, err := conn.PgConn().Exec(ctx, drop.String()).ReadAll(); err != nil {
		if err := exec("rolling back", "ROLLBACK TO SAVEPOINT safegrd_change_log; RELEASE SAVEPOINT safegrd_change_log"); err != nil {
			return err
		}
		r.Warn(fmt.Sprintf("the change log came with the database and could not be removed (%v).\n"+
			"   Its trigger on each table goes on logging every write. If this database will not be backed up\n"+
			"   with change_log: true, remove it: DROP SCHEMA safegrd CASCADE;", err))
		return nil
	}
	if err := exec("releasing", "RELEASE SAVEPOINT safegrd_change_log"); err != nil {
		return err
	}
	if err := exec("saving", "SAVEPOINT safegrd_change_log_schema"); err != nil {
		return err
	}
	if _, err := conn.PgConn().Exec(ctx, "DROP SCHEMA safegrd").ReadAll(); err != nil {
		// Something else is in it: the schema stays with what it holds.
		if err := exec("rolling back", "ROLLBACK TO SAVEPOINT safegrd_change_log_schema"); err != nil {
			return err
		}
	}
	if err := exec("releasing", "RELEASE SAVEPOINT safegrd_change_log_schema"); err != nil {
		return err
	}
	r.ChangeLogRemoved = true
	return nil
}

// WithoutChangeLog is meta without the change log's tables, with its totals
// counted again: what a restore that dropped the change log brings back.
func WithoutChangeLog(meta *model.SnapshotMetadata) *model.SnapshotMetadata {
	out := *meta
	out.TableStats = nil
	for _, t := range meta.TableStats {
		if t.Schema != changeLogSchema {
			out.TableStats = append(out.TableStats, t)
		}
	}
	out.CalculateTotals()
	return &out
}

// NewNativeRestorer creates a restorer for targetURL.
func NewNativeRestorer(targetURL string) *NativeRestorer {
	return &NativeRestorer{targetURL: targetURL, Warn: func(msg string) {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", msg)
	}}
}

// Restore loads the archive in one transaction: a restore that fails part
// way leaves the target as empty as it found it, never half a database that
// looks like the real one. It refuses a target that already holds tables, and
// holds every table's loaded row count to the manifest.
func (r *NativeRestorer) Restore(ctx context.Context, src io.Reader) (*model.SnapshotMetadata, error) {
	conn, err := connectPostgres(ctx, r.targetURL)
	if err != nil {
		return nil, fmt.Errorf("could not connect to the restore target: %w", err)
	}
	defer conn.Close(context.Background())
	filtered := len(r.Schemas) > 0 || len(r.DataOnlySchemas) > 0
	if !filtered {
		if err := checkTargetEmpty(ctx, conn); err != nil {
			return nil, err
		}
	}
	// wantRows and wantSQL say what of a schema the restore loads.
	wantRows := func(schema string) bool { return !filtered || r.Schemas[schema] || r.DataOnlySchemas[schema] }
	wantSQL := func(schema string) bool { return !filtered || r.Schemas[schema] }

	known, err := serverSettings(ctx, conn)
	if err != nil {
		return nil, err
	}

	pgConn := conn.PgConn()
	exec := func(what, sqlText string) error {
		if _, err := pgConn.Exec(ctx, sqlText).ReadAll(); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	if err := exec("starting the restore transaction", "BEGIN"); err != nil {
		return nil, err
	}
	parallel := r.Parallel > 1 && len(r.ParallelTables) > 0 && !filtered
	parallelDone := false
	committed := false
	defer func() {
		if !committed {
			_, _ = pgConn.Exec(context.Background(), "ROLLBACK").ReadAll()
		}
	}()

	var manifest *model.SnapshotMetadata
	loaded := map[string]int64{}
	var sawSchema, sawSequences, legacySchema bool
	var super bool
	// The tables the backup's role could not read, and the foreign keys
	// that pointed at them, which cannot be restored without them.
	var leftOut map[string]bool
	var droppedKeys []string
	if err := conn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super); err != nil {
		return nil, fmt.Errorf("could not read the restoring role: %w", err)
	}
	// notLoaded names the tables of a data-only schema whose rows stayed in
	// the snapshot: the target has no such table, or the restoring role may
	// not insert into it. A hosted Supabase project owns auth and storage
	// through service roles, and postgres may write auth.users but not
	// auth.schema_migrations or storage.migrations; a restore that stopped
	// at those never put a user back. They are left out and said, and the
	// row-count check skips them. A schema none of whose tables could be
	// loaded is still refused: there was nothing to restore into.
	notLoaded := map[string]string{}
	loadable := map[string]int{}
	loOwners := map[uint32]string{}
	loLoaded := loObjects{}
	var cronJobs []CronJob

	// loadAll commits the schema and loads every table's rows at once over
	// r.Parallel connections, then opens the transaction the rest of the
	// restore runs in.
	loadAll := func() error {
		parallelDone = true
		r.LoadedInParallel = true
		if err := exec("committing the schema before the rows load", "COMMIT"); err != nil {
			return err
		}
		counts, err := loadTablesParallel(ctx, r.targetURL, r.ParallelTables, r.Parallel)
		for k, n := range counts {
			loaded[k] += n
		}
		if err != nil {
			return fmt.Errorf("%w. The rows load over %d connections at once, outside one transaction, so the target holds the schema and what loaded before this. "+
				"Drop the target database, create it empty, and restore again", err, r.Parallel)
		}
		return exec("starting the rest of the restore", "BEGIN")
	}

	streams := &tableStreams{
		consume: func(schema, table string, rd io.Reader) error {
			if !wantRows(schema) {
				_, err := io.Copy(io.Discard, rd)
				return err
			}
			if filtered && r.DataOnlySchemas[schema] {
				var exists, canInsert bool
				if err := conn.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL, coalesce(has_table_privilege(current_user, to_regclass($1), 'INSERT'), false)",
					pgx.Identifier{schema, table}.Sanitize()).Scan(&exists, &canInsert); err != nil {
					return fmt.Errorf("checking %s.%s on the target: %w", schema, table, err)
				}
				switch {
				case !exists:
					notLoaded[schema+"."+table] = "the target has no such table"
				case !canInsert:
					notLoaded[schema+"."+table] = "the restoring role may not insert into it"
				}
				if _, left := notLoaded[schema+"."+table]; left {
					_, err := io.Copy(io.Discard, rd)
					return err
				}
				loadable[schema]++
			}
			tag, err := pgConn.CopyFrom(ctx, rd, "COPY "+pgx.Identifier{schema, table}.Sanitize()+" FROM STDIN (FORMAT binary)")
			if err != nil {
				if filtered && r.DataOnlySchemas[schema] {
					return fmt.Errorf("loading rows into %s.%s, which has to exist already with the backup's columns: %w", schema, table, err)
				}
				return fmt.Errorf("loading %s.%s: %w", schema, table, err)
			}
			loaded[schema+"."+table] += tag.RowsAffected()
			return nil
		},
		other: func(hdr *tar.Header, rd io.Reader) error {
			if oid, ok := parseLargeObjectEntry(hdr.Name); ok {
				// A --schema restore goes into a database that is not
				// only this snapshot's; large objects are the database's,
				// not a schema's, and stay out of it.
				if filtered {
					_, err := io.Copy(io.Discard, rd)
					return err
				}
				n, sum, err := loadLargeObject(ctx, conn, oid, rd)
				if err != nil {
					return err
				}
				loLoaded[oid] = struct {
					size int64
					sum  []byte
				}{n, sum}
				if owner := loOwners[oid]; owner != "" && !r.NoOwner {
					stmt := fmt.Sprintf("ALTER LARGE OBJECT %d OWNER TO %s", oid, pgx.Identifier{owner}.Sanitize())
					if err := exec("saving", "SAVEPOINT safegrd_ownership"); err != nil {
						return err
					}
					if _, err := pgConn.Exec(ctx, stmt).ReadAll(); err != nil {
						if err := exec("rolling back", "ROLLBACK TO SAVEPOINT safegrd_ownership; RELEASE SAVEPOINT safegrd_ownership"); err != nil {
							return err
						}
						r.SkippedOwnership = append(r.SkippedOwnership, stmt)
						return nil
					}
					return exec("releasing", "RELEASE SAVEPOINT safegrd_ownership")
				}
				return nil
			}
			switch hdr.Name {
			case entryCronJobs:
				if err := json.NewDecoder(rd).Decode(&cronJobs); err != nil {
					return fmt.Errorf("the archive's pg_cron jobs are unreadable: %w", err)
				}
				return nil
			case entryLargeObjects:
				var list []largeObject
				if err := json.NewDecoder(rd).Decode(&list); err != nil {
					return fmt.Errorf("the archive's list of large objects is unreadable: %w", err)
				}
				for _, lo := range list {
					loOwners[lo.OID] = lo.Owner
				}
			case entryManifest:
				data, err := io.ReadAll(rd)
				if err != nil {
					return err
				}
				var m model.SnapshotMetadata
				if err := json.Unmarshal(data, &m); err != nil {
					return fmt.Errorf("the archive's manifest is unreadable: %w", err)
				}
				manifest = &m
			case entryLeftOut:
				var tables []LeftOutTable
				if err := json.NewDecoder(rd).Decode(&tables); err != nil {
					return fmt.Errorf("the archive's list of left-out tables is unreadable: %w", err)
				}
				leftOut = map[string]bool{}
				for _, t := range tables {
					leftOut[t.String()] = true
				}
			case entryRoles:
				data, err := io.ReadAll(rd)
				if err != nil {
					return err
				}
				return r.createRoles(ctx, conn, parseRolesSQL(data), super)
			case entryPreData, entrySchema, entryPostData, entrySequences:
				if parallel && !parallelDone && (hdr.Name == entryPostData || hdr.Name == entrySequences) {
					if err := loadAll(); err != nil {
						return err
					}
				}
				data, err := io.ReadAll(rd)
				if err != nil {
					return err
				}
				sqlText := stripPublicSchemaOwner(dropUnknownSettings(string(data), known))
				if hdr.Name == entryPostData && len(leftOut) > 0 {
					var dropped []string
					sqlText, dropped = dropKeysReferencing(sqlText, leftOut)
					droppedKeys = append(droppedKeys, dropped...)
				}
				var ownership []string
				switch {
				case r.NoOwner:
					sqlText = stripOwnership(sqlText)
				case !super && hdr.Name != entrySequences:
					// A role that is not a superuser may own what it
					// creates and grant on what it owns, and no more. What
					// it cannot do is run afterwards, one statement at a
					// time, so one refusal does not end the restore.
					sqlText, ownership = splitOwnership(sqlText)
				}
				if filtered {
					if hdr.Name == entrySequences {
						sqlText = filterSequenceSQL(sqlText, wantSQL)
					} else {
						sqlText = filterSchemaSQL(sqlText, wantSQL)
					}
				}
				if err := exec("running "+hdr.Name, sqlText); err != nil {
					if filtered && hdr.Name != entrySequences {
						return fmt.Errorf("%w. The chosen schemas' objects have to be absent from the target: drop them first, or restore their rows only with --data-only-schema", err)
					}
					return err
				}
				for _, stmt := range ownership {
					if filtered && !ownershipStatementWanted(stmt, wantSQL) {
						continue
					}
					if err := exec("saving", "SAVEPOINT safegrd_ownership"); err != nil {
						return err
					}
					if _, err := pgConn.Exec(ctx, stmt).ReadAll(); err != nil {
						if err := exec("rolling back", "ROLLBACK TO SAVEPOINT safegrd_ownership; RELEASE SAVEPOINT safegrd_ownership"); err != nil {
							return err
						}
						r.SkippedOwnership = append(r.SkippedOwnership, strings.TrimSuffix(stmt, ";"))
						continue
					}
					if err := exec("releasing", "RELEASE SAVEPOINT safegrd_ownership"); err != nil {
						return err
					}
				}
				switch hdr.Name {
				case entrySchema:
					sawSchema, legacySchema = true, true
				case entryPreData:
					sawSchema = true
				case entrySequences:
					sawSequences = true
				}
			}
			return nil
		},
	}
	if err := streams.Run(tar.NewReader(src)); err != nil {
		return nil, err
	}
	if !sawSchema {
		return nil, fmt.Errorf("the archive holds no schema; it is not a Postgres snapshot")
	}
	if manifest == nil {
		return nil, fmt.Errorf("the archive holds no manifest.json")
	}
	// Current archives count exactly; before, a count at or above 10,000
	// rows was Postgres's estimate and cannot be held to.
	for schema := range r.DataOnlySchemas {
		if loadable[schema] == 0 {
			var missing []string
			for name := range notLoaded {
				if strings.HasPrefix(name, schema+".") {
					missing = append(missing, name)
				}
			}
			sort.Strings(missing)
			return nil, fmt.Errorf("loading rows into %s, which has to exist already with the backup's tables and columns: none of its tables could be loaded (%s)", schema, strings.Join(missing, ", "))
		}
	}
	if manifest.SchemaSource != "" {
		for _, t := range manifest.TableStats {
			if !wantRows(t.Schema) {
				continue
			}
			if _, left := notLoaded[t.Schema+"."+t.TableName]; left {
				continue
			}
			if got := loaded[t.Schema+"."+t.TableName]; got != t.RowCount {
				return nil, fmt.Errorf("%s.%s loaded %d rows; the snapshot recorded %d", t.Schema, t.TableName, got, t.RowCount)
			}
		}
	}
	// The large objects loaded are the ones the backup read, digest for
	// digest; the transaction has not committed, so a mismatch leaves the
	// target as it was.
	if !filtered && manifest.LargeObjects > manifest.LargeObjectsLeftOut {
		if d := loLoaded.digest(); d.n != manifest.LargeObjects-manifest.LargeObjectsLeftOut || d.hex() != manifest.LargeObjectsDigest {
			return nil, fmt.Errorf("the large objects loaded are not the snapshot's: %s with digest %s, where the snapshot recorded %s with %s; nothing was committed",
				largeObjectsWords(d.n), shortDigest(d.hex()), largeObjectsWords(manifest.LargeObjects-manifest.LargeObjectsLeftOut), shortDigest(manifest.LargeObjectsDigest))
		}
	}
	if parallel && !parallelDone {
		if err := loadAll(); err != nil {
			return nil, err
		}
	}
	if err := r.dropChangeLog(ctx, conn, exec); err != nil {
		return nil, err
	}
	// pg_cron's jobs, after the rows they would act on. A --schema restore
	// goes into a database with jobs of its own, which a job of the same
	// name would rewrite, so it creates none.
	if len(cronJobs) > 0 {
		if filtered {
			r.CronJobs = make([]CronJobResult, len(cronJobs))
			for i, j := range cronJobs {
				r.CronJobs[i] = CronJobResult{CronJob: j, Why: "a --schema restore creates no pg_cron job"}
			}
		} else {
			r.CronJobs = restoreCronJobs(ctx, conn, cronJobs, r.CronJobsActive)
		}
	}
	if r.InTransaction != nil {
		if err := r.InTransaction(ctx, conn); err != nil {
			return nil, fmt.Errorf("nothing was committed: %w", err)
		}
	}
	if r.BeforeCommit != nil {
		if err := r.BeforeCommit(); err != nil {
			return nil, fmt.Errorf("nothing was committed: %w", err)
		}
	}
	if err := exec("committing the restore", "COMMIT"); err != nil {
		return nil, err
	}
	committed = true
	// Only a whole database takes the source's settings and privileges: a
	// --schema restore goes into a database that is someone else's too,
	// such as a Supabase project.
	whole := len(r.Schemas) == 0 && len(r.DataOnlySchemas) == 0
	if r.DatabaseSettings && whole && manifest != nil && (len(manifest.DatabaseSettings) > 0 || len(manifest.RoleSettings) > 0 || len(manifest.DatabaseGrants) > 0) {
		grants := manifest.DatabaseGrants
		if r.NoOwner {
			grants = nil // --no-owner restores no privileges
		}
		r.applyDatabaseSettings(ctx, conn, manifest.DatabaseSettings, manifest.RoleSettings, grants)
	}

	switch {
	case legacySchema:
		r.Warn("This snapshot's schema was captured without pg_dump. The rows are restored in full, but foreign keys,\n" +
			"   views, triggers, functions and enum types are not, and a column type the old extractor did not know may differ.")
	}
	if len(notLoaded) > 0 {
		names := make([]string, 0, len(notLoaded))
		for name := range notLoaded {
			names = append(names, name)
		}
		sort.Strings(names)
		rows := map[string]int64{}
		if manifest != nil {
			for _, t := range manifest.TableStats {
				rows[t.Schema+"."+t.TableName] = t.RowCount
			}
		}
		parts := make([]string, 0, len(names))
		for _, name := range names {
			parts = append(parts, fmt.Sprintf("%s (%s; %d rows in the snapshot)", name, notLoaded[name], rows[name]))
		}
		r.Warn(fmt.Sprintf("%d tables of the rows-only schemas were not loaded: %s.", len(names), strings.Join(parts, ", ")))
	}
	if len(leftOut) > 0 {
		names := make([]string, 0, len(leftOut))
		for name := range leftOut {
			names = append(names, name)
		}
		sort.Strings(names)
		msg := fmt.Sprintf("This snapshot does not hold %d tables its backup's role could not read: %s.", len(names), strings.Join(names, ", "))
		if len(droppedKeys) > 0 {
			msg += fmt.Sprintf("\n   %d foreign keys that point at them were not restored: %s.", len(droppedKeys), strings.Join(droppedKeys, ", "))
		}
		r.Warn(msg)
	}
	if n := len(r.SkippedOwnership); n > 0 {
		shown := r.SkippedOwnership
		if len(shown) > 5 {
			shown = shown[:5]
		}
		r.Warn(fmt.Sprintf("%d ownership or privilege statements were skipped: the restoring role is not a superuser and may not run them.\n"+
			"   Those objects belong to the restoring role. Restore as a superuser to keep every owner and grant.\n     %s", n, strings.Join(shown, "\n     ")))
	}
	if manifest != nil && manifest.LargeObjectsLeftOut > 0 {
		r.Warn(fmt.Sprintf("This snapshot does not hold %s the backup's role could not read; the rows that point at them are restored without them.",
			largeObjectsWords(manifest.LargeObjectsLeftOut)))
	}
	if !sawSequences {
		r.Warn("This snapshot predates recorded sequence positions: every sequence starts over, so the next insert\n" +
			"   may reuse an existing id. Set each one past its column's maximum before the application writes.")
	}
	return manifest, nil
}

// createRoles creates, inside the restore's transaction, every role roles.sql
// carries that the target lacks, and records each. On a connection that is
// not a superuser the new role is granted to the restoring role, so the
// OWNER TO statements that follow, and the sandbox's cleanup, may act as it.
// listSettings are the settings whose recorded value is a list of
// identifiers, written as it is; any other value is one string literal.
var listSettings = map[string]bool{"search_path": true, "temp_tablespaces": true,
	"session_preload_libraries": true, "local_preload_libraries": true}

var settingNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// applyDatabaseSettings sets each recorded "name=value" on the target
// database. A setting the restoring role may not set is said, with the
// statement to run, and the restore stands.
func (r *NativeRestorer) applyDatabaseSettings(ctx context.Context, conn *pgx.Conn, settings []string, roleSettings []model.RoleSetting, grants []model.DatabaseGrant) {
	var db string
	if err := conn.QueryRow(ctx, "SELECT current_database()").Scan(&db); err != nil {
		r.Warn(fmt.Sprintf("The source database's settings were not applied (%v): %s.", err, strings.Join(settings, "; ")))
		return
	}
	dbIdent := pgx.Identifier{db}.Sanitize()
	var failed []string
	apply := func(prefix, kv string) {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !settingNameRe.MatchString(name) {
			failed = append(failed, kv+" (not a setting this restore can write)")
			return
		}
		v := "'" + strings.ReplaceAll(value, "'", "''") + "'"
		if listSettings[strings.ToLower(name)] {
			v = value
		}
		stmt := prefix + " SET " + name + " = " + v
		if _, err := conn.Exec(ctx, stmt); err != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", stmt, err))
		}
	}
	for _, kv := range settings {
		apply("ALTER DATABASE "+dbIdent, kv)
	}
	// A role's setting in this database alone. Setting it takes a
	// superuser or a role that may administer that role, which a
	// restoring role often is not; then it is said.
	for _, rs := range roleSettings {
		apply("ALTER ROLE "+pgx.Identifier{rs.Role}.Sanitize()+" IN DATABASE "+dbIdent, rs.Setting)
	}
	// The source's privileges on the database replace the default, which
	// lets every role connect.
	if len(grants) > 0 {
		run := func(stmt string) {
			if _, err := conn.Exec(ctx, stmt); err != nil {
				failed = append(failed, fmt.Sprintf("%s (%v)", stmt, err))
			}
		}
		run("REVOKE ALL ON DATABASE " + dbIdent + " FROM PUBLIC")
		for _, g := range grants {
			priv := strings.ToUpper(g.Privilege)
			if g.Role == "" || (priv != "CONNECT" && priv != "CREATE" && priv != "TEMPORARY") {
				continue
			}
			grantee := "PUBLIC"
			if g.Role != "PUBLIC" {
				grantee = pgx.Identifier{g.Role}.Sanitize()
			}
			stmt := "GRANT " + priv + " ON DATABASE " + dbIdent + " TO " + grantee
			if g.Grantable {
				stmt += " WITH GRANT OPTION"
			}
			run(stmt)
		}
	}
	if len(failed) > 0 {
		verb := "were"
		if len(failed) == 1 {
			verb = "was"
		}
		r.Warn(fmt.Sprintf("%d of the source database's settings %s not applied; set them as a superuser or the database's owner:\n     %s",
			len(failed), verb, strings.Join(failed, "\n     ")))
	}
}

func (r *NativeRestorer) createRoles(ctx context.Context, conn *pgx.Conn, d *roleDump, super bool) error {
	have := map[string]bool{}
	rows, err := conn.Query(ctx, "SELECT rolname FROM pg_roles")
	if err != nil {
		return fmt.Errorf("could not list the target's roles: %w", err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		have[n] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	pgConn := conn.PgConn()
	created := map[string]bool{}
	for _, name := range d.names() {
		if have[name] {
			continue
		}
		for _, stmt := range d.createStatements(name, super) {
			if _, err := pgConn.Exec(ctx, stmt).ReadAll(); err != nil {
				return fmt.Errorf("creating role %s, which the snapshot's schema names and the target lacks: %w. "+
					"Restore as a superuser or a role with CREATEROLE, or create the role on the target first", name, err)
			}
		}
		if !super {
			if _, err := pgConn.Exec(ctx, "GRANT "+quoteRole(name)+" TO CURRENT_USER").ReadAll(); err != nil {
				return fmt.Errorf("granting the new role %s to the restoring role: %w", name, err)
			}
		}
		created[name] = true
		r.CreatedRoles = append(r.CreatedRoles, name)
	}
	// Memberships among the carried roles, for the roles created here. A
	// role the target already had keeps the memberships it has.
	for _, m := range d.members {
		if created[m[1]] && (have[m[0]] || created[m[0]]) {
			if _, err := pgConn.Exec(ctx, "GRANT "+quoteRole(m[0])+" TO "+quoteRole(m[1])).ReadAll(); err != nil {
				return fmt.Errorf("granting %s to %s as the snapshot had it: %w", m[0], m[1], err)
			}
		}
	}
	return nil
}

var sessionSetRe = regexp.MustCompile(`(?m)^SET ([a-z_]+) = [^;\n]*;\n`)

// tocHeaderRe matches the header pg_dump writes before each object in a
// plain-text dump:
//
//	--
//	-- Name: users; Type: TABLE; Schema: public; Owner: -
//	--
//
// Schema is "-" for an object outside any schema: a schema itself, an
// extension, an event trigger.
var tocHeaderRe = regexp.MustCompile(`(?m)^--\n-- Name: (.*?); Type: ([A-Z ]+); Schema: ([^;\n]*); Owner: [^\n]*\n--\n`)

// filterSchemaSQL keeps, of a pg_dump section, the preamble before the first
// object (session settings) and the objects of the schemas keep allows. Of
// the objects in no schema it keeps a schema's own CREATE when keep allows
// that schema, and extensions, which pg_dump writes as IF NOT EXISTS; it
// drops the rest, which belong to the whole database.
func filterSchemaSQL(sqlText string, keep func(schema string) bool) string {
	matches := tocHeaderRe.FindAllStringSubmatchIndex(sqlText, -1)
	if len(matches) == 0 {
		return sqlText
	}
	var b strings.Builder
	b.WriteString(sqlText[:matches[0][0]])
	for i, m := range matches {
		end := len(sqlText)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		name, typ, schema := sqlText[m[2]:m[3]], sqlText[m[4]:m[5]], sqlText[m[6]:m[7]]
		switch {
		case schema != "-":
			if !keep(schema) {
				continue
			}
		case typ == "SCHEMA":
			if !keep(name) {
				continue
			}
		case typ == "EXTENSION":
		default:
			continue
		}
		b.WriteString(sqlText[m[0]:end])
	}
	return b.String()
}

// referencesRe captures the table a foreign key constraint points at, each
// part quoted or bare, as pg_dump writes it.
var referencesRe = regexp.MustCompile(`REFERENCES ((?:"(?:[^"]|"")+"|[^\s."(]+))\.((?:"(?:[^"]|"")+"|[^\s."(]+))\(`)

func unquoteIdent(s string) string {
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return s
}

// dropKeysReferencing removes, from a post-data section, the foreign key
// constraints that point at a table in tables (keyed schema.table), and
// names each one it removed.
func dropKeysReferencing(sqlText string, tables map[string]bool) (string, []string) {
	matches := tocHeaderRe.FindAllStringSubmatchIndex(sqlText, -1)
	if len(matches) == 0 {
		return sqlText, nil
	}
	var b strings.Builder
	var dropped []string
	b.WriteString(sqlText[:matches[0][0]])
	for i, m := range matches {
		end := len(sqlText)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		if sqlText[m[4]:m[5]] == "FK CONSTRAINT" {
			if ref := referencesRe.FindStringSubmatch(sqlText[m[1]:end]); ref != nil && tables[unquoteIdent(ref[1])+"."+unquoteIdent(ref[2])] {
				dropped = append(dropped, sqlText[m[6]:m[7]]+"."+sqlText[m[2]:m[3]])
				continue
			}
		}
		b.WriteString(sqlText[m[0]:end])
	}
	return b.String(), dropped
}

// setvalRe matches one line of sequences.sql and captures the sequence's
// schema, quoted or bare.
var setvalRe = regexp.MustCompile(`^SELECT pg_catalog\.setval\('(?:"((?:[^"]|"")+)"|([^".]+))\.`)

// filterSequenceSQL keeps the setval lines of the schemas keep allows.
func filterSequenceSQL(sqlText string, keep func(schema string) bool) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(sqlText, "\n") {
		m := setvalRe.FindStringSubmatch(line)
		if m == nil {
			b.WriteString(line)
			continue
		}
		schema := m[2]
		if m[1] != "" {
			schema = strings.ReplaceAll(m[1], `""`, `"`)
		}
		if keep(schema) {
			b.WriteString(line)
		}
	}
	return b.String()
}

// extensionCommentRe matches pg_dump's COMMENT ON EXTENSION lines. Only an
// extension's owner may comment on it, and on a managed database the provider
// installed the extension as its own superuser, so the line aborts the whole
// restore. The comment is the extension's stock description; nothing is lost.
var extensionCommentRe = regexp.MustCompile(`(?m)^COMMENT ON EXTENSION [^\n]*;\n`)

var alterColumnSetRe = regexp.MustCompile(`^(ALTER TABLE (?:ONLY )?.+ ALTER COLUMN .+ SET \()([^()\n]+)(\);)$`)

// StripInternalAttOptions removes PostgreSQL's internal pg_attver attribute
// option from ALTER TABLE ... ALTER COLUMN ... SET (...) lines. Patched
// PostgreSQL releases store pg_attver in pg_attribute.attoptions; older
// pg_dump binaries emit it verbatim, and older servers reject it with
// SQLSTATE 22023 ("unrecognized parameter \"pg_attver\""). When pg_attver is
// the only option, the line is dropped; other options beside it are kept.
func StripInternalAttOptions(sqlText string) string {
	if !strings.Contains(sqlText, "pg_attver=") {
		return sqlText
	}
	var b strings.Builder
	b.Grow(len(sqlText))
	for _, chunk := range strings.SplitAfter(sqlText, "\n") {
		if chunk == "" {
			continue
		}
		line := strings.TrimRight(chunk, "\r\n")
		eol := chunk[len(line):]
		rewritten, keep := StripInternalAttOptionsLine(line)
		if !keep {
			continue
		}
		b.WriteString(rewritten)
		b.WriteString(eol)
	}
	return b.String()
}

// StripInternalAttOptionsLine removes pg_attver entries from one SQL line.
// keep is false when pg_attver was the statement's only attribute option.
func StripInternalAttOptionsLine(line string) (rewritten string, keep bool) {
	if !strings.Contains(line, "pg_attver=") {
		return line, true
	}
	m := alterColumnSetRe.FindStringSubmatch(line)
	if m == nil {
		return line, true
	}
	parts := strings.Split(m[2], ",")
	kept := make([]string, 0, len(parts))
	removed := false
	for _, p := range parts {
		opt := strings.TrimSpace(p)
		if opt == "" {
			continue
		}
		if k, _, ok := strings.Cut(opt, "="); ok && strings.TrimSpace(k) == "pg_attver" {
			removed = true
			continue
		}
		kept = append(kept, opt)
	}
	if !removed {
		return line, true
	}
	if len(kept) == 0 {
		return "", false
	}
	return m[1] + strings.Join(kept, ", ") + m[3], true
}

// dropUnknownSettings removes the session SETs pg_dump writes for a setting
// the target server does not have. pg_dump writes for its own version, not the
// server's: pg_dump 18 sets transaction_timeout, which a PostgreSQL 16 server
// rejects, and the whole restore is one transaction. psql shrugs such an
// error off; a restore that stops at the first error has to not send it.
func dropUnknownSettings(sqlText string, known map[string]bool) string {
	sqlText = extensionCommentRe.ReplaceAllString(sqlText, "")
	sqlText = StripInternalAttOptions(sqlText)
	return sessionSetRe.ReplaceAllStringFunc(sqlText, func(line string) string {
		if known[sessionSetRe.FindStringSubmatch(line)[1]] {
			return line
		}
		return ""
	})
}

func serverSettings(ctx context.Context, conn *pgx.Conn) (map[string]bool, error) {
	rows, err := conn.Query(ctx, "SELECT name FROM pg_settings")
	if err != nil {
		return nil, fmt.Errorf("could not read the restore target's settings: %w", err)
	}
	defer rows.Close()
	known := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		known[n] = true
	}
	return known, rows.Err()
}

// checkTargetEmpty refuses a restore into a database that already holds
// tables. The archive's schema would collide with them part way through, and
// older restores appended the snapshot's rows to whatever was there.
func checkTargetEmpty(ctx context.Context, conn *pgx.Conn) error {
	var n int
	// Relations an extension owns do not count: a managed database arrives
	// with pg_stat_statements' view or PostGIS's spatial_ref_sys already in it.
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r', 'p', 'v', 'm') AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
		  AND NOT EXISTS (SELECT 1 FROM pg_depend d
		                  WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')`).Scan(&n); err != nil {
		return fmt.Errorf("could not inspect the restore target: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("the restore target already holds %d table(s) or view(s); restore into a new, empty database "+
			"(for example: createdb restored_copy) and point --target at it", n)
	}
	return nil
}

// defaultConnectTimeout bounds connecting to a database that does not answer.
// pgx waits for ever without one: a source that accepted the TCP connection
// and then said nothing held a backup open past five minutes, under the daemon
// with no failure reported and no alert. A connect_timeout in the URL wins.
const defaultConnectTimeout = 30 * time.Second

func connectPostgres(ctx context.Context, url string) (*pgx.Conn, error) {
	cfg, err := postgresConnConfig(url)
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg)
}

func postgresConnConfig(url string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	return cfg, nil
}

// replicaRead says how far behind its primary a standby had replayed, read
// in the backup's own snapshot, or nil on a primary. A backup from a read
// replica is as old as the last transaction the replica replayed, which is
// what a person restoring it needs to know.
func replicaRead(ctx context.Context, tx pgx.Tx) (*model.ReplicaRead, error) {
	var standby bool
	if err := tx.QueryRow(ctx, "SELECT pg_is_in_recovery()").Scan(&standby); err != nil {
		return nil, fmt.Errorf("failed to ask whether the server is a standby: %w", err)
	}
	if !standby {
		return nil, nil
	}
	var replayed *time.Time
	var lag *float64
	if err := tx.QueryRow(ctx, "SELECT pg_last_xact_replay_timestamp(), extract(epoch FROM now() - pg_last_xact_replay_timestamp())::float8").Scan(&replayed, &lag); err != nil {
		return nil, fmt.Errorf("failed to read how far the standby has replayed: %w", err)
	}
	r := &model.ReplicaRead{}
	if replayed != nil {
		t := replayed.UTC()
		r.ReplayedAt = &t
	}
	if lag != nil && *lag > 0 {
		r.LagSeconds = *lag
	}
	return r, nil
}

// TableData is one table's rows for a parallel restore: Open writes its
// binary COPY stream to w.
type TableData struct {
	Schema, Table string
	Open          func(w io.Writer) error
}

// ParallelLimit caps n by the connections the server has free, keeping two
// for everyone else; at least 1.
func ParallelLimit(ctx context.Context, targetURL string, n int) int {
	if n <= 1 {
		return 1
	}
	conn, err := connectPostgres(ctx, targetURL)
	if err != nil {
		return 1
	}
	defer conn.Close(context.Background())
	var free int
	if err := conn.QueryRow(ctx, "SELECT current_setting('max_connections')::int - (SELECT count(*) FROM pg_stat_activity)::int").Scan(&free); err != nil {
		return n
	}
	if free-2 < n {
		n = free - 2
	}
	return max(n, 1)
}

// loadTablesParallel loads each table's rows over its own connection, n at
// a time, and returns the rows each loaded, by schema.table. The first
// failure stops the tables not yet started.
func loadTablesParallel(ctx context.Context, targetURL string, tables []TableData, n int) (map[string]int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	counts := map[string]int64{}
	var first error
	work := make(chan TableData)
	var wg sync.WaitGroup
	for i := 0; i < min(n, len(tables)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := connectPostgres(ctx, targetURL)
			if err != nil {
				mu.Lock()
				if first == nil {
					first = fmt.Errorf("opening a connection to load rows: %w", err)
				}
				mu.Unlock()
				cancel()
				for range work {
				}
				return
			}
			defer conn.Close(context.Background())
			for t := range work {
				if ctx.Err() != nil {
					continue
				}
				pr, pw := io.Pipe()
				go func() { pw.CloseWithError(t.Open(pw)) }()
				tag, err := conn.PgConn().CopyFrom(ctx, pr, "COPY "+pgx.Identifier{t.Schema, t.Table}.Sanitize()+" FROM STDIN (FORMAT binary)")
				pr.CloseWithError(io.ErrClosedPipe)
				mu.Lock()
				if err != nil && first == nil {
					first = fmt.Errorf("loading %s.%s: %w", t.Schema, t.Table, err)
					cancel()
				} else if err == nil {
					counts[t.Schema+"."+t.Table] += tag.RowsAffected()
				}
				mu.Unlock()
			}
		}()
	}
	for _, t := range tables {
		work <- t
	}
	close(work)
	wg.Wait()
	return counts, first
}

// readRowsParallel reads every table not carried over d.Parallel
// connections, each in tx's snapshot, largest table first, and records each
// table's row count on meta. It returns the first failure.
func (d *NativeDumper) readRowsParallel(ctx context.Context, tx pgx.Tx, meta *model.SnapshotMetadata, carry map[string]int64) error {
	var snapshot string
	if err := tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snapshot); err != nil {
		return fmt.Errorf("failed to export the snapshot the rows are read in: %w", err)
	}
	var todo []int
	for i := range meta.TableStats {
		t := &meta.TableStats[i]
		if n, ok := carry[t.Schema+"."+t.TableName]; ok {
			t.RowCount, t.Carried = n, true
			continue
		}
		todo = append(todo, i)
	}
	sort.SliceStable(todo, func(a, b int) bool { return meta.TableStats[todo[a]].SizeBytes > meta.TableStats[todo[b]].SizeBytes })
	d.ReadAtOnce = len(todo)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var first error
	fail := func(err error) {
		mu.Lock()
		if first == nil {
			first = err
		}
		mu.Unlock()
		cancel()
	}
	work := make(chan int)
	var wg sync.WaitGroup
	for n := 0; n < min(d.Parallel, len(todo)); n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			drain := func() {
				for range work {
				}
			}
			conn, err := connectPostgres(ctx, d.databaseURL)
			if err != nil {
				fail(fmt.Errorf("opening a connection to read rows: %w", err))
				drain()
				return
			}
			defer conn.Close(context.Background())
			dbrole.TakeLoginRole(ctx, conn)
			if _, err := conn.Exec(ctx, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"); err != nil {
				fail(fmt.Errorf("starting a reading transaction: %w", err))
				drain()
				return
			}
			if _, err := conn.Exec(ctx, "SET TRANSACTION SNAPSHOT "+quoteLiteral(snapshot)); err != nil {
				fail(fmt.Errorf("importing the backup's snapshot: %w", err))
				drain()
				return
			}
			for i := range work {
				if ctx.Err() != nil {
					continue
				}
				t := &meta.TableStats[i]
				var rows int64
				err := d.Rows(ctx, t.Schema, t.TableName, func(w io.Writer) (int64, error) {
					tag, err := conn.PgConn().CopyTo(ctx, w, "COPY "+pgx.Identifier{t.Schema, t.TableName}.Sanitize()+" TO STDOUT (FORMAT binary)")
					if err != nil {
						if words := damagedPage(t.Schema, t.TableName, err); words != nil {
							return 0, words
						}
						return 0, fmt.Errorf("failed to copy %s.%s: %w", t.Schema, t.TableName, err)
					}
					rows = tag.RowsAffected()
					return rows, nil
				})
				if err != nil {
					fail(err)
					continue
				}
				mu.Lock()
				t.RowCount = rows
				mu.Unlock()
			}
		}()
	}
	for _, i := range todo {
		if ctx.Err() != nil {
			break
		}
		work <- i
	}
	close(work)
	wg.Wait()
	return first
}
