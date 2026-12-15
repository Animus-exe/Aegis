package aegis

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Only the encrypted representation reaches the filesystem. This private
// type must never be part of the public config, status, history or logs.
type providerBinding struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Key      string `json:"key"`
}

var errProviderFile = errors.New("check ai.dashboardFile, the private state directory and the original dashboard token")

// The service configuration stays immutable. The active model and provider
// belong to a monitor or CLI check. The raw key never enters either Config.
func (c *Config) effectiveProvider(s localSecrets) *Config {
	if c.AI == nil || c.AI.DashboardFile == "" {
		return c
	}
	cfg, ai := *c, *c.AI
	ai.Provider, ai.Model = s.provider, s.model
	cfg.AI = &ai
	return &cfg
}

func (c *Config) acceptsBinding(b providerBinding, dashboard [sha256.Size]byte) bool {
	if !validModelID(b.Model) || !keyPattern.MatchString(b.Key) || len(b.Key) > 512 || strings.Contains(b.Model, b.Key) {
		return false
	}
	switch b.Provider {
	case "anthropic", "openai":
	case "deepseek":
		if b.Model != "deepseek-flash" && b.Model != "deepseek-v4-pro" {
			return false
		}
	default:
		return false
	}
	// Catch common mistakes before sending a credential to another service.
	if strings.HasPrefix(b.Key, "sk-ant-") && b.Provider != "anthropic" ||
		(strings.HasPrefix(b.Key, "sk-proj-") || strings.HasPrefix(b.Key, "sk-svcacct-")) && b.Provider != "openai" {
		return false
	}
	for _, value := range []string{b.Key, b.Model} {
		digest := sha256.Sum256([]byte(value))
		if digest == dashboard {
			return false
		}
		for _, cred := range c.Credentials {
			if digest == cred.digest {
				return false
			}
		}
	}
	if i := c.Intelligence; i != nil && i.Endpoint != "" {
		token, err := readCoordinatorToken(i.TokenFile)
		if err != nil || token == b.Key || token == b.Model {
			return false
		}
	}
	return c.separateProvider((&AIConfig{Provider: b.Provider}).providerURL())
}

// The generated 256-bit dashboard token lives separately from writable state.
// Bind the ciphertext to this site's public origin and the format version.
func (c *Config) providerCipher(dashboard [sha256.Size]byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, dashboard[:], nil, "aegis/provider/v1/"+c.PublicOrigin, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Pin the service-owned directory. Never follow a credential symlink or
// overwrite a foreign, public, hard-linked or non-regular file.
func (c *Config) providerDirectory() (*os.Root, string, error) {
	file := c.AI.DashboardFile
	dir, name := filepath.Dir(file), filepath.Base(file)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, "", errProviderFile
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", errProviderFile
	}
	if pinned, err := root.Stat("."); err != nil || !os.SameFile(info, pinned) {
		root.Close()
		return nil, "", errProviderFile
	}
	return root, name, nil
}

func (c *Config) readDashboardProvider(dashboard [sha256.Size]byte) (*providerBinding, error) {
	root, name, err := c.providerDirectory()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return c.openBinding(root, name, dashboard)
}

func (c *Config) openBinding(root *os.Root, name string, dashboard [sha256.Size]byte) (*providerBinding, error) {
	f, err := openStateEntry(root, name, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errProviderFile
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 2049))
	var sealed []byte
	if err != nil || len(data) > 2048 || json.Unmarshal(data, &sealed) != nil {
		return nil, errProviderFile
	}
	box, err := c.providerCipher(dashboard)
	if err != nil {
		return nil, errProviderFile
	}
	plain, err := box.Open(nil, nil, sealed, nil)
	if err != nil {
		return nil, errProviderFile
	}
	defer clear(plain)
	var b providerBinding
	if json.Unmarshal(plain, &b) != nil || !c.acceptsBinding(b, dashboard) {
		return nil, errProviderFile
	}
	return &b, nil
}

func (c *Config) saveDashboardProvider(ctx context.Context, dashboard [sha256.Size]byte, b *providerBinding) error {
	root, name, err := c.providerDirectory()
	if err != nil {
		return err
	}
	defer root.Close()
	previous, err := c.openBinding(root, name, dashboard)
	if err != nil || ctx.Err() != nil {
		return errProviderFile
	}
	if b == nil {
		if previous == nil {
			return nil
		}
		if err := root.Remove(name); err != nil {
			return errProviderFile
		}
		return nil
	}
	box, err := c.providerCipher(dashboard)
	if err != nil {
		return errProviderFile
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return errProviderFile
	}
	defer clear(plain)
	data, err := json.Marshal(box.Seal(nil, nil, plain, nil))
	if err != nil || saveState(ctx, root, name, data) != nil {
		return errProviderFile
	}
	return nil
}
