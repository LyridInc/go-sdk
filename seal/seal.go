package seal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Class is a data class. Each class has its own root key in the key service,
// so the right to open one class does not give the right to open another.
type Class string

const (
	ClassKubeconfig Class = "kc"      // cluster kubeconfigs
	ClassInfra      Class = "infra"   // data-center credentials, Vega configs, cluster templates
	ClassCerts      Class = "certs"   // TLS certificates and their private keys
	ClassFields     Class = "fields"  // database fields
	ClassContent    Class = "content" // code bundles, manifests, charts, values
)

// Errors returned by this package. Test for them with errors.Is.
var (
	// ErrPlaintext: the data is not sealed and plain data is not allowed.
	ErrPlaintext = errors.New("seal: data is not sealed, and plain data is not allowed")
	// ErrMalformed: the data carries the sealed marker but cannot be parsed.
	ErrMalformed = errors.New("seal: malformed sealed data")
	// ErrUnsupported: the sealed data names a format version or algorithm this build does not know.
	ErrUnsupported = errors.New("seal: unsupported format version or algorithm")
	// ErrWrongAccount: the object was sealed for another account.
	ErrWrongAccount = errors.New("seal: sealed for a different account")
	// ErrWrongClass: the data was sealed as another class than the caller
	// expects. A service that may open one class must not be able to pass
	// its data off as another.
	ErrWrongClass = errors.New("seal: sealed as a different class")
	// ErrAuth: the data does not open. It was modified, moved to another path,
	// document or field, or it belongs to another key.
	ErrAuth = errors.New("seal: data does not open (modified, moved, or sealed with another key)")
	// ErrNoAccountKey: the account has no key for this class (or not this version).
	ErrNoAccountKey = errors.New("seal: no account key")
	// ErrKeyDestroyed: the account key was destroyed. Data sealed with it is gone for good.
	ErrKeyDestroyed = errors.New("seal: account key destroyed")
	// ErrConflict: another writer changed the active account key first.
	ErrConflict = errors.New("seal: account key changed by another writer")
	// ErrTooLarge: the object is larger than MaxObjectSize.
	ErrTooLarge = errors.New("seal: object too large")
	// ErrNotConfigured: sealed data was met, or sealing was asked for, without a key service.
	ErrNotConfigured = errors.New("seal: no key service configured")
	// ErrAlreadySealed: the data handed in for sealing is already sealed.
	ErrAlreadySealed = errors.New("seal: data is already sealed")
	// ErrInvalid: an argument is missing or not acceptable.
	ErrInvalid = errors.New("seal: invalid argument")
)

const (
	// MaxObjectSize is the largest object SealObject accepts. Larger objects
	// need the chunked form, which this version does not have yet.
	MaxObjectSize = 64 << 20

	keySize   = 32 // AES-256
	nonceSize = 12 // GCM standard nonce
	tagSize   = 16 // GCM tag

	// DefaultCacheTTL is how long an opened account key may stay in memory.
	DefaultCacheTTL = 10 * time.Minute
	// DefaultCacheSize is how many opened account keys are kept at most.
	DefaultCacheSize = 1000
)

// Options configures a Sealer.
type Options struct {
	// Keys wraps and unwraps account keys. Required.
	Keys KeyService
	// Accounts stores the wrapped account keys. Required.
	Accounts AccountKeys
	// AllowPlaintext makes OpenObject and OpenField return data that is not
	// sealed unchanged, with wasSealed=false. Off, such data is ErrPlaintext.
	AllowPlaintext bool
	// NoCreate stops this Sealer from creating the first key of an account.
	// Set it in services that must only read (the key service refuses them anyway).
	NoCreate bool
	// CacheTTL and CacheSize bound the in-memory cache of opened account keys.
	// Zero means the defaults. CacheTTL above DefaultCacheTTL is cut to it.
	CacheTTL  time.Duration
	CacheSize int

	// For tests.
	Rand io.Reader
	Now  func() time.Time
}

// Sealer seals and opens objects and fields. It is safe for concurrent use.
type Sealer struct {
	keys       KeyService
	accounts   AccountKeys
	allowPlain bool
	noCreate   bool
	cache      *keyCache
	rand       io.Reader
	now        func() time.Time
}

// New returns a Sealer.
func New(o Options) (*Sealer, error) {
	if o.Keys == nil || o.Accounts == nil {
		return nil, fmt.Errorf("%w: Keys and Accounts are required", ErrInvalid)
	}
	if _, inMemory := o.Accounts.(*MemoryAccountKeys); inMemory {
		if p := protectedEnv(); p != "" {
			return nil, fmt.Errorf("%w: the in-memory account key store must not be used when %s: it loses every key at restart", ErrInvalid, p)
		}
	}
	ttl := o.CacheTTL
	if ttl <= 0 || ttl > DefaultCacheTTL {
		ttl = DefaultCacheTTL
	}
	size := o.CacheSize
	if size <= 0 {
		size = DefaultCacheSize
	}
	s := &Sealer{keys: o.Keys, accounts: o.Accounts, allowPlain: o.AllowPlaintext, noCreate: o.NoCreate, rand: o.Rand, now: o.Now}
	if s.rand == nil {
		s.rand = rand.Reader
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.cache = newKeyCache(ttl, size, s.now)
	return s, nil
}

// AllowsPlaintext reports whether this Sealer passes plain data through.
func (s *Sealer) AllowsPlaintext() bool { return s.allowPlain }

// Forget drops the opened keys of one account from memory. Call it after an
// account's keys were rotated or destroyed, so this process stops using them at once.
func (s *Sealer) Forget(account string) { s.cache.forget(CanonicalAccount(account)) }

// CanonicalAccount returns the one spelling of an account id that is written
// into sealed data: lower case, and a bare 32-digit id gets the dashes of a
// UUID. Storage paths use the bare form and the database the dashed one;
// both must lead to the same account key.
func CanonicalAccount(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) == 32 && isHex(id) {
		return id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:32]
	}
	return id
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validClass(c Class) bool {
	if len(c) == 0 || len(c) > 32 {
		return false
	}
	for i := 0; i < len(c); i++ {
		ch := c[i]
		if !(ch >= 'a' && ch <= 'z' || i > 0 && (ch >= '0' && ch <= '9' || ch == '-')) {
			return false
		}
	}
	return true
}

func validAccount(a string) bool {
	if len(a) == 0 || len(a) > 128 {
		return false
	}
	for i := 0; i < len(a); i++ {
		ch := a[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.') {
			return false
		}
	}
	return true
}

// activeKey returns the account key new data is sealed with, creating the
// account's first key when there is none. The caller owns the returned copy
// and must wipe it.
func (s *Sealer) activeKey(ctx context.Context, account string, class Class) (int, []byte, error) {
	for attempt := 0; attempt < 3; attempt++ {
		version, wrapped, err := s.accounts.Active(ctx, account, class)
		if err == nil {
			if version < 1 {
				return 0, nil, fmt.Errorf("seal: load active account key: %w: the store returned version %d", ErrMalformed, version)
			}
			key, err := s.openAccountKey(ctx, account, class, version, wrapped)
			return version, key, err
		}
		if !errors.Is(err, ErrNoAccountKey) {
			return 0, nil, fmt.Errorf("seal: load active account key: %w", err)
		}
		if s.noCreate {
			return 0, nil, fmt.Errorf("seal: this service does not create account keys: %w", err)
		}
		version, key, err := s.newAccountKey(ctx, account, class, 0)
		if errors.Is(err, ErrConflict) {
			continue // another writer created it first: use theirs
		}
		return version, key, err
	}
	return 0, nil, fmt.Errorf("seal: create account key: %w", ErrConflict)
}

// newAccountKey creates the key version that follows after (0 for the first
// key of an account) and stores it, if after is still the newest version.
// The caller owns the returned copy and must wipe it.
func (s *Sealer) newAccountKey(ctx context.Context, account string, class Class, after int) (int, []byte, error) {
	want := after + 1
	key := make([]byte, keySize)
	if _, err := io.ReadFull(s.rand, key); err != nil {
		return 0, nil, fmt.Errorf("seal: random: %w", err)
	}
	// The record that is wrapped names the account, class and version the
	// key is for.
	record := packAccountKey(account, class, want, key)
	wrapped, err := s.keys.Wrap(ctx, class, record)
	if err != nil {
		wipe(key)
		wipe(record)
		return 0, nil, fmt.Errorf("seal: wrap new account key: %w", err)
	}
	// Prove the wrapped form opens to the same record before anything is
	// sealed with it. A key that cannot be unwrapped loses data.
	back, err := s.keys.Unwrap(ctx, class, wrapped)
	same := err == nil && equalKey(back, record)
	wipe(back)
	wipe(record)
	if !same {
		wipe(key)
		if err == nil {
			err = errors.New("unwrapped key differs")
		}
		return 0, nil, fmt.Errorf("seal: verify new account key: %w", err)
	}
	version, err := s.accounts.Create(ctx, account, class, after, wrapped)
	if err != nil {
		wipe(key)
		if errors.Is(err, ErrConflict) {
			return 0, nil, err
		}
		return 0, nil, fmt.Errorf("seal: store new account key: %w", err)
	}
	if version != want {
		wipe(key)
		return 0, nil, fmt.Errorf("seal: store new account key: %w: the store numbered it %d, not %d", ErrMalformed, version, want)
	}
	s.cache.put(account, class, version, key)
	return version, key, nil
}

// RotateAccountKey gives the account a new key for the class and returns
// its version. New data is sealed with it; data sealed with older versions
// still opens. It returns ErrConflict if another writer rotated first.
func (s *Sealer) RotateAccountKey(ctx context.Context, class Class, account string) (int, error) {
	account = CanonicalAccount(account)
	switch {
	case !validClass(class):
		return 0, fmt.Errorf("%w: class %q", ErrInvalid, class)
	case !validAccount(account):
		return 0, fmt.Errorf("%w: account id", ErrInvalid)
	case s.noCreate:
		return 0, fmt.Errorf("%w: this service does not create account keys", ErrInvalid)
	}
	current, _, err := s.accounts.Active(ctx, account, class)
	if err != nil {
		return 0, fmt.Errorf("seal: load active account key: %w", err)
	}
	version, key, err := s.newAccountKey(ctx, account, class, current)
	wipe(key)
	return version, err
}

// EnsureAccountKey makes sure the account has a key for the class, creating
// the first one if there is none. Sealing does this by itself; call it ahead
// of time when a service that may not create keys (Options.NoCreate, or a
// role without the right to wrap) is going to seal for the account.
func (s *Sealer) EnsureAccountKey(ctx context.Context, class Class, account string) error {
	account = CanonicalAccount(account)
	switch {
	case !validClass(class):
		return fmt.Errorf("%w: class %q", ErrInvalid, class)
	case !validAccount(account):
		return fmt.Errorf("%w: account id", ErrInvalid)
	}
	_, key, err := s.activeKey(ctx, account, class)
	wipe(key)
	return err
}

const accountKeyMagic = "lyrseal/account-key/v1"

// packAccountKey builds what is handed to the key service for wrapping: the
// key together with the account, class and version it belongs to. Without
// this, anyone who can write the account key store could make a wrapped key
// of one account (one they know) the key of another.
func packAccountKey(account string, class Class, version int, key []byte) []byte {
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(version))
	return joinAAD([]byte(accountKeyMagic), []byte(account), []byte(class), v[:], key)
}

// unpackAccountKey returns the key from an unwrapped record, after checking
// that the record is for exactly this account, class and version.
func unpackAccountKey(record []byte, account string, class Class, version int) ([]byte, error) {
	want := packAccountKey(account, class, version, make([]byte, keySize))
	if len(record) != len(want) {
		return nil, fmt.Errorf("%w: account key record has the wrong size", ErrMalformed)
	}
	head := len(want) - keySize
	if !equalKey(record[:head], want[:head]) {
		return nil, fmt.Errorf("%w: account key record belongs to another account, class or version", ErrAuth)
	}
	key := make([]byte, keySize)
	copy(key, record[head:])
	return key, nil
}

// accountKey returns one version of an account key. The caller owns the copy and must wipe it.
func (s *Sealer) accountKey(ctx context.Context, account string, class Class, version int) ([]byte, error) {
	if key, ok := s.cache.get(account, class, version); ok {
		return key, nil
	}
	wrapped, err := s.accounts.Get(ctx, account, class, version)
	if err != nil {
		return nil, fmt.Errorf("seal: load account key v%d: %w", version, err)
	}
	return s.openAccountKey(ctx, account, class, version, wrapped)
}

func (s *Sealer) openAccountKey(ctx context.Context, account string, class Class, version int, wrapped string) ([]byte, error) {
	if key, ok := s.cache.get(account, class, version); ok {
		return key, nil
	}
	record, err := s.keys.Unwrap(ctx, class, wrapped)
	if err != nil {
		return nil, fmt.Errorf("seal: unwrap account key: %w", err)
	}
	key, err := unpackAccountKey(record, account, class, version)
	wipe(record)
	if err != nil {
		return nil, fmt.Errorf("seal: unwrap account key: %w", err)
	}
	s.cache.put(account, class, version, key)
	return key, nil
}

// wrapDEK seals a data key with an account key. Result: nonce | ciphertext+tag.
func (s *Sealer) wrapDEK(accountKey, dek, aad []byte) ([]byte, error) {
	gcm, err := newGCM(accountKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, nonceSize, nonceSize+len(dek)+tagSize)
	if _, err := io.ReadFull(s.rand, out); err != nil {
		return nil, fmt.Errorf("seal: random: %w", err)
	}
	return gcm.Seal(out, out[:nonceSize], dek, aad), nil
}

func unwrapDEK(accountKey, wrapped, aad []byte) ([]byte, error) {
	if len(wrapped) != nonceSize+keySize+tagSize {
		return nil, ErrMalformed
	}
	gcm, err := newGCM(accountKey)
	if err != nil {
		return nil, err
	}
	dek, err := gcm.Open(nil, wrapped[:nonceSize], wrapped[nonceSize:], aad)
	if err != nil {
		return nil, ErrAuth
	}
	return dek, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("%w: key must be 32 bytes", ErrInvalid)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// joinAAD builds associated data from parts so that no two different lists
// of parts give the same bytes: each part is preceded by its length.
func joinAAD(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += 4 + len(p)
	}
	out := make([]byte, 0, n)
	var l [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		out = append(out, l[:]...)
		out = append(out, p...)
	}
	return out
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func equalKey(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
