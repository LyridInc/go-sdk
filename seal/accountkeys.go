package seal

import (
	"context"
	"sync"
)

// AccountKeys stores the wrapped account keys. A wrapped key is useless
// without the key service, so this store may live in the ordinary database.
//
// Versions start at 1. At most one version per account and class is active:
// that is the one new data is sealed with. Older versions stay readable
// until they are destroyed.
type AccountKeys interface {
	// Active returns the version new data is sealed with.
	// It returns ErrNoAccountKey when the account has none.
	Active(ctx context.Context, account string, class Class) (version int, wrapped string, err error)
	// Get returns one version. It returns ErrNoAccountKey when that version
	// does not exist and ErrKeyDestroyed when it was destroyed.
	Get(ctx context.Context, account string, class Class, version int) (wrapped string, err error)
	// Create stores a new version and makes it the active one. after is the
	// version the caller saw as active, 0 for none. If the active version is
	// no longer after, Create stores nothing and returns ErrConflict. This
	// must be atomic: two services may try to create an account's first key
	// at the same moment, and both must end up using the same one.
	Create(ctx context.Context, account string, class Class, after int, wrapped string) (version int, err error)
}

// MemoryAccountKeys keeps account keys in memory. For tests and local
// development: everything sealed with it is lost when the process ends.
type MemoryAccountKeys struct {
	mu   sync.Mutex
	keys map[string][]memKey // account + class -> versions, index = version-1
}

type memKey struct {
	wrapped   string
	destroyed bool
}

// NewMemoryAccountKeys returns an empty in-memory store.
func NewMemoryAccountKeys() *MemoryAccountKeys {
	return &MemoryAccountKeys{keys: make(map[string][]memKey)}
}

func memID(account string, class Class) string { return account + "\x00" + string(class) }

func (m *MemoryAccountKeys) Active(_ context.Context, account string, class Class) (int, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs := m.keys[memID(account, class)]
	if len(vs) == 0 {
		return 0, "", ErrNoAccountKey
	}
	last := vs[len(vs)-1]
	if last.destroyed {
		return 0, "", ErrKeyDestroyed
	}
	return len(vs), last.wrapped, nil
}

func (m *MemoryAccountKeys) Get(_ context.Context, account string, class Class, version int) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs := m.keys[memID(account, class)]
	if version < 1 || version > len(vs) {
		return "", ErrNoAccountKey
	}
	if vs[version-1].destroyed {
		return "", ErrKeyDestroyed
	}
	return vs[version-1].wrapped, nil
}

func (m *MemoryAccountKeys) Create(_ context.Context, account string, class Class, after int, wrapped string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := memID(account, class)
	if len(m.keys[id]) != after {
		return 0, ErrConflict
	}
	m.keys[id] = append(m.keys[id], memKey{wrapped: wrapped})
	return len(m.keys[id]), nil
}

// Destroy marks every key version of an account as destroyed, in every class.
func (m *MemoryAccountKeys) Destroy(account string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, vs := range m.keys {
		if len(id) > len(account) && id[:len(account)+1] == account+"\x00" {
			for i := range vs {
				vs[i] = memKey{destroyed: true}
			}
		}
	}
}
