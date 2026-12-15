package aegis

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	randv2 "math/rand/v2"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf8"
)

// Update invokes fn with nil for a fresh store. Returning nil leaves the
// document untouched. A remote conflict can rerun fn on a newer snapshot.
type stateBackend interface {
	Update(context.Context, func([]byte) ([]byte, error)) error
}

const stateDocumentLimit = 8 << 20

var errStateDocument = errors.New("expected valid UTF-8 JSON up to 8 MiB")

func checkDocument(data []byte) error {
	if len(data) > stateDocumentLimit || !utf8.Valid(data) || !json.Valid(data) {
		return errStateDocument
	}
	return nil
}

func validateStateBackend(file, endpoint, tokenFile string) error {
	if file != "" {
		if !secretPath(file) || endpoint != "" || tokenFile != "" {
			return errors.New("use an absolute intelligence file or an endpoint and tokenFile, never both")
		}
		return nil
	}
	origin, err := parseOrigin(endpoint)
	if err != nil || !secretPath(tokenFile) {
		return errors.New("use a coordinator origin and an absolute tokenFile")
	}
	u, _ := url.Parse(origin)
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !ip.IsLoopback() {
		return errors.New("coordinator requires HTTPS except on literal loopback")
	}
	return nil
}

func readCoordinatorToken(file string) (string, error) {
	if !secretPath(file) {
		return "", errors.New("use an absolute coordinator tokenFile")
	}
	token, err := (&Config{}).readSecret(file)
	if err != nil || len(token) < 32 {
		return "", errors.New("use a separate private coordinator token file with at least 32 characters")
	}
	return token, nil
}

func newStateBackend(file, endpoint, tokenFile string) (stateBackend, error) {
	if err := validateStateBackend(file, endpoint, tokenFile); err != nil {
		return nil, err
	}
	if file != "" {
		return stateFile(file), nil
	}
	token, err := readCoordinatorToken(tokenFile)
	if err != nil {
		return nil, err
	}
	origin, _ := parseOrigin(endpoint)
	return newCoordinatorClient(origin, token), nil
}

type stateFile string

// A randomized, capped delay avoids making every contender wake together.
func stateRetry(ctx context.Context, n int) error {
	delay := time.Millisecond << min(n, 5)
	timer := time.NewTimer(delay + randv2.N(delay))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func stateRegular(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1 && int(st.Uid) == os.Geteuid() && info.Mode().IsRegular() && info.Mode().Perm()&0177 == 0
}

// Relative opens and replacement stay in one pinned, operator-controlled
// directory. A persistent sidecar keeps the lock independent of data renames.
func openStateEntry(root *os.Root, name string, flags int) (*os.File, error) {
	if flags&os.O_CREATE != 0 {
		// Root.OpenFile may resolve relative symbolic links inside the
		// directory. Exclusive creation prevents creating their targets.
		f, err := root.OpenFile(name, flags|os.O_EXCL, 0600)
		if err == nil || !errors.Is(err, os.ErrExist) {
			return f, err
		}
		flags &^= os.O_CREATE
	}
	current, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !stateRegular(current) {
		return nil, errors.New("unsafe state file or lock")
	}
	f, err := root.OpenFile(name, flags|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, statErr := f.Stat()
	if statErr != nil || !os.SameFile(opened, current) || !stateRegular(opened) {
		f.Close()
		return nil, errors.New("use a private owner-only regular state file and lock without links")
	}
	return f, nil
}

func loadState(root *os.Root, name string) ([]byte, error) {
	f, err := openStateEntry(root, name, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > stateDocumentLimit {
		return nil, errStateDocument
	}
	b := make([]byte, info.Size())
	_, err = io.ReadFull(f, b)
	if err != nil {
		return nil, err
	}
	return b, checkDocument(b)
}

func saveState(ctx context.Context, root *os.Root, name string, data []byte) error {
	if err := checkDocument(data); err != nil {
		return err
	}
	tmp := ".aegis-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = root.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close(), ctx.Err()); err != nil {
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	committed = true
	return d.Sync()
}

func (file stateFile) Update(ctx context.Context, fn func([]byte) ([]byte, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, name := filepath.Dir(string(file)), filepath.Base(string(file))
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("use a state directory owned by the service with no group or other write permissions")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if pinned, err := root.Stat("."); err != nil || !os.SameFile(info, pinned) {
		return errors.New("state directory changed")
	}
	lock, err := openStateEntry(root, name+".lock", os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	defer lock.Close()
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		if err := stateRetry(ctx, n); err != nil {
			return err
		}
	}
	opened, statErr := lock.Stat()
	current, err := root.Lstat(name + ".lock")
	if statErr != nil || err != nil || !os.SameFile(opened, current) || !stateRegular(opened) || opened.Size() != 0 {
		return errors.New("state lock changed or is unsafe")
	}
	data, err := loadState(root, name)
	if err != nil {
		return err
	}
	next, err := fn(data)
	if err != nil {
		return err
	}
	if next == nil {
		return ctx.Err()
	}
	return saveState(ctx, root, name, next)
}
