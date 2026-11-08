package cli

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/safegrd/cli/pkg/config"
	"github.com/safegrd/cli/pkg/crypto"
	"github.com/safegrd/cli/pkg/dump"
	"github.com/safegrd/cli/pkg/model"
	"github.com/safegrd/cli/pkg/storage"
	"github.com/spf13/cobra"
)

func newInitCmd() *cobra.Command {
	var (
		dbURL         string
		storageType   string
		s3Bucket      string
		s3Prefix      string
		s3Region      string
		s3Endpoint    string
		localPath     string
		retentionDays int
		wormMode      string
		nodeName      string
		initForce     bool
		laravelRoot   string
		surfaceID     string
		migrations    string
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up this host: generate a keypair and write the config",
		Long: `Generates an age keypair and writes the local configuration.

Nothing leaves this machine: init is the offline half of setup, and a node set up
this way can back up and restore standalone. To register it with a remote server
so the console can track it, run 'safegrd enroll' (which will run this step for
you if you have not already).

--laravel adds a Laravel app as a surface. On a host that is set up already it
adds the surface to the config and leaves the key, the node and the storage as
they are, so it can run after 'safegrd enroll'.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			serverURL := resolveServerURL()

			// The database is a surface: every backup source in the file is.
			// Checked before anything is written.
			var dbSurface *config.SurfaceConfig
			laravelFound := ""
			if laravelRoot != "" {
				surface, found, err := initLaravelSurface(laravelRoot, surfaceID, dbURL, migrations)
				if err != nil {
					return err
				}
				dbSurface, laravelFound = &surface, found
			} else if migrations != "" || surfaceID != "" {
				return fmt.Errorf("--migrations-table and --surface-id go with --laravel. Nothing was written")
			} else if dbURL != "" {
				surface, err := initDatabaseSurface(dbURL)
				if err != nil {
					return err
				}
				dbSurface = &surface
			}

			// Refuse to overwrite an existing config.
			//
			// init used to write a fresh default config over whatever was
			// there: database_url, bucket, endpoint, credentials, node_id and
			// retention_days discarded, worm_mode reset from GOVERNANCE to
			// COMPLIANCE, and key_path repointed at a NEWLY GENERATED key.
			//
			// That last part is the one that loses data. The old key file stays
			// on disk, but nothing in the config refers to it any more, and
			// every snapshot written before that moment is sealed to a
			// recipient the config no longer names. Someone who then follows
			// the "back up your key" advice backs up the wrong key.
			//
			// This is the command a confused operator runs twice, so it refuses
			// rather than merging: a merge would still have to decide what to
			// do about a key that already exists, and quietly deciding is what
			// caused the problem.
			targetPath := cfgFile
			if targetPath == "" {
				defaultPath, err := config.DefaultConfigFile()
				if err != nil {
					return err
				}
				targetPath = defaultPath
			}
			// A Laravel app joins a host that is set up already: only the
			// surface is added, so the key and its custody stay as they are.
			if laravelRoot != "" && !initForce && fileExists(targetPath) {
				for _, f := range []string{"storage", "s3-bucket", "s3-prefix", "s3-region", "s3-endpoint", "local-path", "retention-days", "worm-mode", "node-name"} {
					if cmd.Flags().Changed(f) {
						return fmt.Errorf("--%s changes the host's setup, and %s exists already, so init --laravel only adds the surface. "+
							"Edit the config for that, or pass --force to start over. Nothing was written", f, targetPath)
					}
				}
				if cfgLoadErr != nil {
					return fmt.Errorf("the config at %s cannot be read: %w. Nothing was written", targetPath, cfgLoadErr)
				}
				id, had, err := mergeLaravelSurface(cfg, *dbSurface, surfaceID != "")
				if err != nil {
					return err
				}
				if had {
					fmt.Printf("Surface %s already backs up %s; the config was left as it is.\n", id, dbSurface.Roots[0])
				} else {
					if _, err := saveConfig(); err != nil {
						return err
					}
					fmt.Printf("Added surface %s to %s: the Laravel app at %s\n", id, targetPath, dbSurface.Roots[0])
				}
				fmt.Printf("   %s\n\n", laravelFound)
				printLaravelSchedule(id, hostIsEnrolled(cfg))
				return nil
			}
			if !initForce && fileExists(targetPath) {
				return fmt.Errorf(
					"refusing to overwrite the existing config at %s\n"+
						"  init writes a fresh config, which would discard the database URL, storage\n"+
						"  settings and credentials already there, and repoint key_path at a newly\n"+
						"  generated key, leaving every existing snapshot sealed to a key the config\n"+
						"  no longer names.\n\n"+
						"  Edit that file directly, or pass --force if you mean to start over\n"+
						"  (back up the key it currently names first)", targetPath)
			}

			if config.StorageType(storageType) == config.StorageTypeSFTP {
				return fmt.Errorf("--storage sftp: init does not write an SFTP storage block. Run init with --storage local, " +
					"then replace the storage block in the config with the sftp one at safegrd.dev/docs/storage. Nothing was written")
			}

			// The storage is checked before anything is written: a key made
			// for a setup that is then refused stays behind for the retry.
			switch config.StorageType(storageType) {
			case config.StorageTypeLocal, config.StorageTypeHosted:
			case config.StorageTypeS3:
				if strings.TrimSpace(s3Bucket) == "" {
					return fmt.Errorf("--storage s3 needs --s3-bucket. Nothing was written")
				}
				probe := config.StorageConfig{Type: config.StorageTypeS3, WORMMode: config.WORMMode(wormMode)}
				if _, err := probe.ResolveWORMMode(); err != nil {
					return fmt.Errorf("--worm-mode: %w. Nothing was written", err)
				}
			default:
				return fmt.Errorf("--storage %q: want local, s3 or hosted. Nothing was written", storageType)
			}

			configDir, err := setupDir()
			if err != nil {
				return err
			}

			// 1. The age keypair. A key already where init puts it, from
			// 'safegrd keygen' or a setup that stopped before writing a
			// config, is kept: no config names it yet, and it may be the
			// key the operator meant this host to use. --force means
			// "start over", and replaces it.
			keyPath := filepath.Join(configDir, "keys", "daemon.key")
			noConfig := !fileExists(filepath.Join(configDir, "config.yaml"))
			var kp *crypto.KeyPair
			if existing, loadErr := crypto.LoadPrivateKey(keyPath); !initForce && noConfig && loadErr == nil {
				recipient, err := recipientFor(existing)
				if err != nil {
					return fmt.Errorf("the age identity at %s could not be read: %w. Nothing was written", keyPath, err)
				}
				kp = &crypto.KeyPair{PublicKey: recipient, PrivateKey: existing}
				fmt.Printf("Kept the age identity already at %s\n", keyPath)
				fmt.Printf("   Public key:  %s\n", kp.PublicKey)
			} else if !initForce && noConfig && fileExists(keyPath) {
				return fmt.Errorf("%s is there and could not be read as an age identity: %w. "+
					"Move it aside or fix it, then run init again. Nothing was written", keyPath, loadErr)
			} else {
				if kp, err = crypto.GenerateKeyPair(); err != nil {
					return fmt.Errorf("failed generating asymmetric keypair: %w", err)
				}
				save := crypto.SavePrivateKey
				if initForce {
					save = crypto.OverwritePrivateKey
				}
				if err := save(kp.PrivateKey, keyPath); err != nil {
					return fmt.Errorf("failed saving private key: %w", err)
				}
				fmt.Printf("Generated an age X25519 keypair\n")
				fmt.Printf("   Public key:  %s\n", kp.PublicKey)
				fmt.Printf("   Private key: %s (mode 0600)\n", keyPath)
			}

			// 2. Prepare Config
			nodeID := "node-" + uuid.New().String()[:8]
			if nodeName == "" {
				nodeName = defaultNodeName()
			}

			cfg = &config.CLIConfig{
				NodeID:    nodeID,
				NodeName:  nodeName,
				ServerURL: serverURL,
				Storage: config.StorageConfig{
					Type:          config.StorageType(storageType),
					Bucket:        s3Bucket,
					Region:        s3Region,
					Endpoint:      s3Endpoint,
					Prefix:        s3Prefix,
					RetentionDays: retentionDays,
					WORMMode:      config.WORMMode(wormMode),
					LocalPath:     localPath,
				},
				Encryption: config.EncryptionConfig{
					PublicKey:  kp.PublicKey,
					PrivateKey: kp.PrivateKey,
					KeyPath:    keyPath,
					Custody:    config.KeyCustodyLocal,
				},
			}

			if cfg.Storage.Type == config.StorageTypeHosted {
				// The lease supplies the bucket, the prefix, the credential and
				// the plan's retention; nothing about it belongs in the file.
				cfg.Storage = config.StorageConfig{Type: config.StorageTypeHosted, WORMMode: config.WORMModeCompliance}
			}

			if cfg.Storage.Type == config.StorageTypeLocal && cfg.Storage.LocalPath == "" {
				cfg.Storage.LocalPath = filepath.Join(configDir, "storage")
			}

			// Verify S3 Object Lock if S3 storage is configured
			if cfg.Storage.Type == config.StorageTypeS3 && cfg.Storage.Bucket != "" {
				s3Prov, err := storage.NewS3Storage(cmd.Context(), cfg.Storage)
				if err == nil {
					err = s3Prov.VerifyBucketObjectLock(cmd.Context())
				}
				switch {
				case cfg.Storage.WORMMode == config.WORMModeNone:
					// The check passes without asking under NONE; "compliance
					// mode is on" here would claim a lock nothing applies.
					fmt.Printf("Object Lock: none (worm_mode: NONE). Backups in bucket %s can be deleted.\n", cfg.Storage.Bucket)
				case err == nil:
					fmt.Printf("Object Lock: %s mode is on for bucket %s\n", strings.ToLower(string(cfg.Storage.WORMMode)), cfg.Storage.Bucket)
				default:
					fmt.Fprintf(os.Stderr, "Warning: could not confirm Object Lock on bucket %s: %v\n   %s.\n",
						cfg.Storage.Bucket, err, objectLockAdvice(err))
				}
			}

			if dbSurface != nil {
				cfg.Surfaces = []config.SurfaceConfig{*dbSurface}
			}

			// 4. Save Config File
			targetConfig, err := saveConfig()
			if err != nil {
				return err
			}
			fmt.Printf("Saved to %s\n\n", targetConfig)
			if laravelRoot != "" {
				fmt.Printf("Added surface %s: the Laravel app at %s\n", dbSurface.ID, dbSurface.Roots[0])
				fmt.Printf("   %s\n", laravelFound)
				fmt.Println("   Keep a copy of the private key file somewhere safe. It is the key that opens these backups.")
				fmt.Println()
				if cfg.Storage.Type == config.StorageTypeHosted {
					fmt.Println("Hosted storage is leased from the remote server, so enroll this host before the first backup:")
					fmt.Println("   safegrd login")
					fmt.Println("   safegrd enroll")
					return nil
				}
				printLaravelSchedule(dbSurface.ID, false)
				return nil
			}
			switch cfg.Storage.Type {
			case config.StorageTypeS3:
				fmt.Printf("Setup complete: backups go to s3://%s.\n", cfg.Storage.Bucket)
			case config.StorageTypeHosted:
				fmt.Println("Setup complete: backups go to SafeGrd-hosted storage once this host is enrolled.")
			default:
				fmt.Printf("Local setup complete: backups go to %s.\n", cfg.Storage.LocalPath)
			}
			fmt.Println("   Keep a copy of the private key file somewhere safe. It is the key that opens these backups.")
			fmt.Println()
			if cfg.Storage.Type == config.StorageTypeHosted {
				fmt.Println("   Hosted storage is leased from the remote server, so enroll this host before")
				fmt.Println("   the first backup:")
				fmt.Println("     safegrd login")
				fmt.Println("     safegrd enroll")
				return nil
			}
			if len(cfg.Surfaces) == 0 {
				fmt.Println("   This config names nothing to back up yet. Back up a database or a directory once:")
				fmt.Println("     safegrd backup --database-url env:DATABASE_URL")
				fmt.Println("     safegrd backup --files /srv/app/uploads")
				fmt.Println("   Or add a surface under surfaces: in the config, or enroll and add one in the console:")
				fmt.Println("     safegrd login")
				fmt.Println("     safegrd enroll")
				return nil
			}
			fmt.Println("   To manage this host from the console, enroll it:")
			fmt.Println("     safegrd login")
			fmt.Println("     safegrd enroll")
			fmt.Println("   Or stay standalone and run a backup right now:")
			fmt.Println("     safegrd backup")
			return nil
		},
	}

	cmd.Flags().StringVar(&dbURL, "database-url", "", "The database to protect, written to the config as its first surface: a URL, or env:VAR / file:/path")
	cmd.Flags().StringVar(&laravelRoot, "laravel", "", "A Laravel app's root (where artisan and .env are), added as a surface. --database-url then overrides the .env's connection")
	cmd.Flags().StringVar(&surfaceID, "surface-id", "", "With --laravel: the surface's id (default: from APP_NAME, else the directory's name)")
	cmd.Flags().StringVar(&migrations, "migrations-table", "", "With --laravel: the table the app records its migrations in, when it is not migrations")
	cmd.Flags().StringVar(&storageType, "storage", "local", "Storage type: 'local', 's3', or 'hosted' (SafeGrd's locked bucket, leased per run)")
	cmd.Flags().StringVar(&s3Bucket, "s3-bucket", "", "S3 bucket, with Object Lock enabled")
	cmd.Flags().StringVar(&s3Prefix, "s3-prefix", "safegrd/snapshots", "Key prefix in the S3 bucket")
	cmd.Flags().StringVar(&s3Region, "s3-region", "us-east-1", "S3 bucket region")
	cmd.Flags().StringVar(&s3Endpoint, "s3-endpoint", "", "S3 endpoint, for MinIO, R2 or another S3-compatible store")
	cmd.Flags().StringVar(&localPath, "local-path", "", "Directory for --storage local (default ~/.safegrd/storage)")
	cmd.Flags().IntVar(&retentionDays, "retention-days", 14, "Days each backup is locked (Object Lock retention)")
	cmd.Flags().StringVar(&wormMode, "worm-mode", "COMPLIANCE", "Object Lock mode for --storage s3: COMPLIANCE, GOVERNANCE, or NONE for a bucket with no Object Lock (DigitalOcean Spaces)")
	cmd.Flags().StringVar(&nodeName, "node-name", "", "Name this host is shown under (default: the hostname)")
	cmd.Flags().BoolVar(&initForce, "force", false,
		"Overwrite an existing config. This discards the settings in it and generates a NEW "+
			"keypair, after which snapshots taken under the old key can only be read with the "+
			"old key; back it up first.")

	return cmd
}

// fileExists reports whether a path is present. An error other than
// "not found" is treated as present: if we cannot tell, refusing is the safe
// answer for a command that would otherwise overwrite.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil || !os.IsNotExist(err)
}

// initDatabaseSurface is the surface `init --database-url` writes. The URL
// is kept as given, a reference included; it is resolved here only to tell
// the engine and name the surface after its database.
func initDatabaseSurface(ref string) (config.SurfaceConfig, error) {
	return databaseSurface(ref, true)
}

// databaseSurface is initDatabaseSurface for a caller that keeps a typed
// password out of the config itself (try), so there is nothing to warn about.
func databaseSurface(ref string, warnPassword bool) (config.SurfaceConfig, error) {
	resolved, err := resolveConfigSecret("database-url", ref)
	if err != nil || resolved == "" {
		fmt.Fprintf(os.Stderr, "Warning: %s cannot be read now, so the surface is written as postgres. "+
			"Change its type in the config if the database is another engine.\n", ref)
		resolved = ""
	} else if !strings.Contains(resolved, "://") && !strings.HasPrefix(strings.ToLower(resolved), "sqlite:") && !strings.Contains(resolved, "=") {
		return config.SurfaceConfig{}, fmt.Errorf("--database-url is not a database URL: give postgres://, mysql://, mariadb://, mongodb:// or sqlite:///path. Nothing was written")
	}
	kind := string(dump.SurfaceTypeOfURL(resolved))
	if resolved == "" || kind == "" {
		kind = string(model.SurfaceTypePostgres)
	}
	id := "db"
	if dump.IsSQLiteURL(resolved) {
		if p, err := dump.SQLitePath(resolved); err == nil {
			id = strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
		}
	} else if u, err := url.Parse(resolved); err == nil && strings.Trim(u.Path, "/") != "" {
		id = strings.Trim(u.Path, "/")
	}
	id = surfaceIDCleaner.ReplaceAllString(strings.ToLower(id), "-")
	if id == "" || id == "-" {
		id = "db"
	}
	// A literal URL is written to the config as typed, password and all.
	if warnPassword && ref == resolved {
		if u, err := url.Parse(resolved); err == nil && u.User != nil {
			if _, has := u.User.Password(); has {
				fmt.Fprintln(os.Stderr, "Warning: the config holds this URL's password. To keep it out, write the URL to a 0600 "+
					"file and pass --database-url file:/path, or env:VAR for a variable the daemon is started with too.")
			}
		}
	}
	return config.SurfaceConfig{ID: id, Type: kind, Name: id, DatabaseURL: ref}, nil
}

var surfaceIDCleaner = regexp.MustCompile(`[^a-z0-9_.-]+`)
