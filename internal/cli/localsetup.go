package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"

	"github.com/google/uuid"
	"github.com/safegrd/cli/pkg/config"
	"github.com/safegrd/cli/pkg/crypto"
)

// ensureLocalSetup makes sure this machine has the two things every other
// command assumes: a node identity, and an Age keypair to encrypt with.
//
// It ensures that both a node identity and an Age keypair are present before
// operations proceed. Whichever setup command runs first performs the local initialization.
//
// Returns whether it generated anything, and whether it adopted an Age identity
// that was already on disk.
func ensureLocalSetup(nodeName string) (created bool, adopted bool, err error) {
	if cfg == nil {
		cfg = config.NewDefaultCLIConfig()
	}

	// A keypair already resolved from key_path or the environment, plus an
	// identity, means the local half is done.
	if cfg.NodeID != "" && cfg.Encryption.PublicKey != "" {
		return false, false, nil
	}

	configDir, err := setupDir()
	if err != nil {
		return false, false, err
	}

	if cfg.Encryption.PublicKey == "" {
		keyPath := filepath.Join(configDir, "keys", "daemon.key")

		// Adopt an identity that is already present before generating one.
		// This handles the retry scenario after a previously interrupted enrollment.
		// If an identity already exists on disk, adopt it rather than failing
		// on key file overwrite.
		if identity, err := crypto.LoadPrivateKey(keyPath); err == nil {
			recipient, recErr := recipientFor(identity)
			if recErr != nil {
				return false, false, fmt.Errorf("the Age identity at %s could not be read: %w", keyPath, recErr)
			}
			cfg.Encryption.PublicKey = recipient
			cfg.Encryption.PrivateKey = identity
			cfg.Encryption.KeyPath = keyPath
			adopted = true
			fmt.Printf("Using the age identity already at %s\n", keyPath)
		} else {
			kp, genErr := crypto.GenerateKeyPair()
			if genErr != nil {
				return false, false, fmt.Errorf("failed generating asymmetric keypair: %w", genErr)
			}
			if saveErr := crypto.SavePrivateKey(kp.PrivateKey, keyPath); saveErr != nil {
				return false, false, fmt.Errorf("failed saving private key: %w", saveErr)
			}
			cfg.Encryption.PublicKey = kp.PublicKey
			cfg.Encryption.PrivateKey = kp.PrivateKey
			cfg.Encryption.KeyPath = keyPath

			fmt.Printf("Generated an age X25519 keypair\n")
			fmt.Printf("   Public key:  %s\n", kp.PublicKey)
			fmt.Printf("   Private key: %s (mode 0600)\n", keyPath)
			created = true
		}
	}

	if cfg.NodeID == "" {
		cfg.NodeID = "node-" + uuid.New().String()[:8]
		created = true
	}
	if cfg.NodeName == "" {
		if nodeName != "" {
			cfg.NodeName = nodeName
		} else {
			cfg.NodeName = defaultNodeName()
		}
	}
	// The built-in default is "./safegrd-storage", relative to wherever the
	// command happens to run. A host set up by `login` then `enroll` kept it,
	// so a backup run from /root and a `list` run from /home saw different
	// stores. A fresh setup pins it next to the config instead.
	if cfg.Storage.Type == config.StorageTypeLocal &&
		(cfg.Storage.LocalPath == "" || cfg.Storage.LocalPath == "./safegrd-storage") {
		cfg.Storage.LocalPath = filepath.Join(configDir, "storage")
	}

	return created, adopted, nil
}

// setupDir is where a fresh setup keeps its key and local storage: beside the
// file --config names, or ~/.safegrd without one. Writing the key under
// ~/.safegrd while the config lives elsewhere split one host's setup across
// two places, and a second config on the same machine found the first one's
// key and refused. The path is absolute, so key_path still resolves when the
// command later runs from another directory.
func setupDir() (string, error) {
	if cfgFile == "" {
		return config.DefaultConfigDir()
	}
	return filepath.Abs(filepath.Dir(cfgFile))
}

// saveConfig writes the config back to wherever it was read from.
func saveConfig() (string, error) {
	target := cfgFile
	if target == "" {
		var err error
		target, err = config.DefaultConfigFile()
		if err != nil {
			return "", err
		}
	}
	// A config first written by login carries the default local directory,
	// which is relative: a backup would write it under whatever directory it
	// ran in. It is anchored where init puts it, beside the config.
	if cfg.Storage.Type == config.StorageTypeLocal && cfg.Storage.LocalPath == "./safegrd-storage" {
		cfg.Storage.LocalPath = filepath.Join(filepath.Dir(target), "storage")
	}
	if err := config.SaveCLIConfig(cfg, target); err != nil {
		return "", fmt.Errorf("failed to save config file: %w", err)
	}
	return target, nil
}

// recipientFor derives the public recipient of an Age identity string.
//
// Kept here rather than added to pkg/crypto because pkg/crypto is one of the
// hand-mirrored twins: a helper there has to land identically in two
// repositories, and this is needed by exactly one caller.
func recipientFor(identity string) (string, error) {
	parsed, err := age.ParseX25519Identity(strings.TrimSpace(identity))
	if err != nil {
		return "", err
	}
	return parsed.Recipient().String(), nil
}

// defaultNodeName is the name a host is shown under when neither --node-name
// nor SAFEGRD_NODE_NAME gives one: the machine's hostname, without its domain
// ("web-01.example.internal" becomes "web-01"), so two hosts enrolled without
// a name can still be told apart in the console.
func defaultNodeName() string {
	h, err := os.Hostname()
	if err != nil {
		return "safegrd-host"
	}
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	if h = strings.TrimSpace(h); h == "" {
		return "safegrd-host"
	}
	return h
}

// noSetupHere is the refusal for a command that reads this host's setup when
// there is none: no config file, and nothing in the environment standing in
// for one. Run on the defaults, doctor and list made ./safegrd-storage in the
// current directory and reported on it as if it were this host's storage.
func noSetupHere() error {
	path := cfgFile
	if path == "" {
		var err error
		if path, err = config.DefaultConfigFile(); err != nil {
			return nil
		}
	}
	if fileExists(path) {
		return nil
	}
	for _, v := range []string{"SAFEGRD_SERVER_TOKEN", "SAFEGRD_DATABASE_URL", "SAFEGRD_STORAGE_BUCKET", "SAFEGRD_PRIVATE_KEY", "SAFEGRD_PUBLIC_KEY"} {
		if os.Getenv(v) != "" {
			return nil
		}
	}
	return fmt.Errorf("no config at %s. %s", path, noSetupFix)
}

// noSetupFix is how a host with no config gets one.
const noSetupFix = "Run 'safegrd init', or 'safegrd login' then 'safegrd enroll'"
