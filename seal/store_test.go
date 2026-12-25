package seal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// memBlobs is object storage in memory, with tags and conditional writes.
type memBlobs struct {
	mu       sync.Mutex
	objects  map[string][]byte
	types    map[string]string
	rev      map[string]int
	puts     int
	beforeIf func() // runs just before a conditional write is checked
}

func newMemBlobs() *memBlobs {
	return &memBlobs{objects: map[string][]byte{}, types: map[string]string{}, rev: map[string]int{}}
}

var errNoSuchKey = errors.New("NoSuchKey")

func (m *memBlobs) GetBlob(_ context.Context, bucket, key string) ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.objects[bucket+"/"+key]
	if !ok {
		return nil, "", errNoSuchKey
	}
	return append([]byte{}, d...), fmt.Sprintf("etag-%d", m.rev[bucket+"/"+key]), nil
}

func (m *memBlobs) PutBlob(_ context.Context, bucket, key string, data []byte, contentType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(bucket+"/"+key, data, contentType)
	return nil
}

func (m *memBlobs) put(path string, data []byte, contentType string) {
	m.objects[path] = append([]byte{}, data...)
	m.types[path] = contentType
	m.rev[path]++
	m.puts++
}

func (m *memBlobs) PutBlobIfMatch(_ context.Context, bucket, key string, data []byte, contentType, etag string) error {
	if m.beforeIf != nil {
		m.beforeIf()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	path := bucket + "/" + key
	if fmt.Sprintf("etag-%d", m.rev[path]) != etag {
		return ErrChanged
	}
	m.put(path, data, contentType)
	return nil
}

func (m *memBlobs) raw(bucket, key string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.objects[bucket+"/"+key]
}

// plainOnly hides the conditional write, like storage that has none.
type plainOnly struct{ BlobStore }

const (
	bucket = "test-clusters"
	key    = "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d/kubeconfigs/one_lyrid-admin.kubeconfig"
)

var kubeconfig = []byte("apiVersion: v1\nkind: Config\nusers:\n- name: admin\n  user:\n    token: not-a-real-token\n")

type storeFixture struct {
	*Store
	blobs  *memBlobs
	sealer *Sealer
	events []Event
}

func newStore(t *testing.T, flags Flags, withSealer bool) *storeFixture {
	t.Helper()
	f := &storeFixture{blobs: newMemBlobs()}
	if withSealer {
		f.sealer = newFixture(t, Options{}).s
	}
	st, err := NewStore(f.blobs, f.sealer, flags)
	if err != nil {
		t.Fatal(err)
	}
	st.OnEvent = func(e Event) { f.events = append(f.events, e) }
	f.Store = st
	return f
}

func (f *storeFixture) kinds() []EventKind {
	var out []EventKind
	for _, e := range f.events {
		out = append(out, e.Kind)
	}
	return out
}

// With the default switches and no key service, a service reads and writes
// exactly what it did before this package.
func TestStoreDefaultChangesNothing(t *testing.T) {
	f := newStore(t, DefaultFlags(), false)
	if err := f.PutSealed(ctx, ClassKubeconfig, acctA, bucket, key, kubeconfig, "application/x-yaml"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.blobs.raw(bucket, key), kubeconfig) || f.blobs.types[bucket+"/"+key] != "application/x-yaml" {
		t.Fatal("default write is not the plain bytes with the caller's content type")
	}
	got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("default read: %v", err)
	}
	if f.blobs.puts != 1 {
		t.Fatal("a default read wrote to storage")
	}
}

func TestStoreSealsWhatItWrites(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	if err := f.PutSealed(ctx, ClassKubeconfig, acctA, bucket, key, kubeconfig, "application/x-yaml"); err != nil {
		t.Fatal(err)
	}
	stored := f.blobs.raw(bucket, key)
	if !IsSealedObject(stored) || bytes.Contains(stored, []byte("not-a-real-token")) {
		t.Fatal("stored object is not sealed")
	}
	got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read back: %v", err)
	}
}

// The case that matters during the move: an object written before sealing
// is read, used, and then sealed where it lies.
func TestStoreReadsPlainThenSealsIt(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true, SealOnRead: true}, true)
	f.blobs.PutBlob(ctx, bucket, key, kubeconfig, "application/x-yaml") // written by an old binary

	got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("first read of the plain object: %v", err)
	}
	stored := f.blobs.raw(bucket, key)
	if !IsSealedObject(stored) {
		t.Fatal("the plain object was not sealed after the read")
	}
	if info, _ := InspectObject(stored); info.Account != acctA || info.Class != ClassKubeconfig {
		t.Fatalf("sealed for %+v", info)
	}
	got, err = f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("second read, now sealed: %v", err)
	}
	if f.blobs.puts != 2 {
		t.Fatalf("storage was written %d times, want 2 (the old write and one sealing)", f.blobs.puts)
	}
	if k := f.kinds(); len(k) != 2 || k[0] != EventPlainRead || k[1] != EventSealedOnRead {
		t.Fatalf("events: %v", k)
	}
}

// A plain object that someone rewrites between our read and our sealing
// must keep the newer content.
func TestStoreSealOnReadDoesNotOverwriteANewerObject(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true, SealOnRead: true}, true)
	f.blobs.PutBlob(ctx, bucket, key, kubeconfig, "")
	newer := []byte("apiVersion: v1\nkind: Config\n# renewed\n")
	f.blobs.beforeIf = func() { f.blobs.PutBlob(ctx, bucket, key, newer, "") }

	got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(f.blobs.raw(bucket, key), newer) {
		t.Fatal("the newer object was overwritten by a sealed copy of the old one")
	}
	if k := f.kinds(); k[len(k)-1] != EventSealOnReadSkipped {
		t.Fatalf("events: %v", k)
	}
}

func TestStoreSealOnReadNeedsConditionalWrites(t *testing.T) {
	blobs := newMemBlobs()
	st, _ := NewStore(plainOnly{blobs}, newFixture(t, Options{}).s, Flags{Write: true, AllowPlaintext: true, SealOnRead: true})
	var events []Event
	st.OnEvent = func(e Event) { events = append(events, e) }
	blobs.PutBlob(ctx, bucket, key, kubeconfig, "")
	got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(blobs.raw(bucket, key), kubeconfig) {
		t.Fatal("sealed in place without a conditional write")
	}
	if events[len(events)-1].Kind != EventSealOnReadSkipped {
		t.Fatalf("events: %+v", events)
	}
}

// failingKeys is a key service that is down.
type failingKeys struct{}

func (failingKeys) Wrap(context.Context, Class, []byte) (string, error) {
	return "", errors.New("key service down")
}
func (failingKeys) Unwrap(context.Context, Class, string) ([]byte, error) {
	return nil, errors.New("key service down")
}

func TestStoreKeyServiceDown(t *testing.T) {
	blobs := newMemBlobs()
	sealer, _ := New(Options{Keys: failingKeys{}, Accounts: NewMemoryAccountKeys()})
	st, _ := NewStore(blobs, sealer, Flags{Write: true, AllowPlaintext: true, SealOnRead: true})
	var events []Event
	st.OnEvent = func(e Event) { events = append(events, e) }

	// A plain object is still read and used; it just is not sealed yet.
	blobs.PutBlob(ctx, bucket, key, kubeconfig, "")
	got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read of a plain object with the key service down: %v", err)
	}
	if !bytes.Equal(blobs.raw(bucket, key), kubeconfig) || events[len(events)-1].Kind != EventSealOnReadFailed {
		t.Fatalf("plain object changed, or no failure event: %+v", events)
	}
	// A write fails. It is never written plain instead.
	if err := st.PutSealed(ctx, ClassKubeconfig, acctA, bucket, "new", kubeconfig, ""); err == nil {
		t.Fatal("write succeeded with the key service down")
	}
	if blobs.raw(bucket, "new") != nil {
		t.Fatal("something was written although sealing failed")
	}
}

func TestStoreWithoutKeyService(t *testing.T) {
	f := newStore(t, DefaultFlags(), false)
	sealedElsewhere := mustSeal(t, newFixture(t, Options{}).s, acctA, bucket+"/"+key, kubeconfig)
	f.blobs.PutBlob(ctx, bucket, key, sealedElsewhere, "")
	if _, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("sealed object without a key service: err = %v, want ErrNotConfigured", err)
	}
	if _, err := NewStore(f.blobs, nil, Flags{Write: true, AllowPlaintext: true}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Write without a key service: %v", err)
	}
	if _, err := f.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("SealInPlace without a key service: %v", err)
	}
}

func TestStoreAfterCutOverRefusesPlain(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: false}, true)
	f.blobs.PutBlob(ctx, bucket, key, kubeconfig, "")
	if _, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("err = %v, want ErrPlaintext", err)
	}
	if err := f.Copy(ctx, ClassKubeconfig, acctA, bucket, key, acctB, bucket, "b/copy", ""); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("copy of a plain object: %v", err)
	}
}

func TestStoreSealInPlace(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	f.blobs.PutBlob(ctx, bucket, key, kubeconfig, "")
	done, err := f.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !done || !IsSealedObject(f.blobs.raw(bucket, key)) {
		t.Fatalf("first run: done=%v err=%v", done, err)
	}
	puts := f.blobs.puts
	done, err = f.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || done || f.blobs.puts != puts {
		t.Fatalf("second run must leave it alone: done=%v err=%v", done, err)
	}
	if got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read after backfill: %v", err)
	}
	// Changed in between: nothing is overwritten.
	f.blobs.PutBlob(ctx, bucket, "other", kubeconfig, "")
	f.blobs.beforeIf = func() { f.blobs.PutBlob(ctx, bucket, "other", []byte("newer"), "") }
	if _, err := f.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, "other"); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed in between: err = %v, want ErrChanged", err)
	}
	if string(f.blobs.raw(bucket, "other")) != "newer" {
		t.Fatal("backfill overwrote a newer object")
	}
}

func TestStoreCopyToAnotherAccount(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	f.PutSealed(ctx, ClassKubeconfig, acctA, bucket, key, kubeconfig, "")
	dstKey := "f0e1d2c3b4a549688776655443322110/kubeconfigs/shared_lyrid-admin.kubeconfig"
	if err := f.Copy(ctx, ClassKubeconfig, acctA, bucket, key, acctB, bucket, dstKey, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := f.GetOpened(ctx, ClassKubeconfig, acctB, bucket, dstKey); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("copy does not open for the new account: %v", err)
	}
	if _, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, dstKey); !errors.Is(err, ErrWrongAccount) {
		t.Fatalf("copy opens for the old account: %v", err)
	}
	// A byte-for-byte copy does not open at the new place.
	f.blobs.PutBlob(ctx, bucket, "raw-copy", f.blobs.raw(bucket, key), "")
	if _, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, "raw-copy"); !errors.Is(err, ErrAuth) {
		t.Fatalf("raw copy: err = %v, want ErrAuth", err)
	}
	// A plain source is sealed on the way.
	f.blobs.PutBlob(ctx, bucket, "plain-src", kubeconfig, "")
	if err := f.Copy(ctx, ClassKubeconfig, acctA, bucket, "plain-src", acctB, bucket, "from-plain", ""); err != nil {
		t.Fatal(err)
	}
	if !IsSealedObject(f.blobs.raw(bucket, "from-plain")) {
		t.Fatal("copy of a plain object was written plain")
	}
}

func TestStoreRefusesSealedInput(t *testing.T) {
	for _, flags := range []Flags{DefaultFlags(), {Write: true, AllowPlaintext: true}} {
		f := newStore(t, flags, true)
		sealed := mustSeal(t, f.sealer, acctA, bucket+"/"+key, kubeconfig)
		if err := f.PutSealed(ctx, ClassKubeconfig, acctA, bucket, key, sealed, ""); !errors.Is(err, ErrAlreadySealed) {
			t.Fatalf("flags %+v: err = %v, want ErrAlreadySealed", flags, err)
		}
	}
}

func TestStorePassesStorageErrorsThrough(t *testing.T) {
	f := newStore(t, DefaultFlags(), false)
	if _, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, "missing"); !errors.Is(err, errNoSuchKey) {
		t.Fatalf("err = %v, want the storage error", err)
	}
}

func TestFlagsFromEnv(t *testing.T) {
	set := func(w, a, r string) {
		t.Setenv("SEAL_WRITE", w)
		t.Setenv("SEAL_ALLOW_PLAINTEXT", a)
		t.Setenv("SEAL_ON_READ", r)
	}
	set("", "", "")
	if f, err := FlagsFromEnv(); err != nil || f != DefaultFlags() {
		t.Fatalf("nothing set: %+v %v", f, err)
	}
	// Sealing what is written does not by itself touch what is already stored.
	set("true", "", "")
	if f, err := FlagsFromEnv(); err != nil || f != (Flags{Write: true, AllowPlaintext: true, SealOnRead: false}) {
		t.Fatalf("write on: %+v %v", f, err)
	}
	set("1", "yes", "on")
	if f, err := FlagsFromEnv(); err != nil || f != (Flags{Write: true, AllowPlaintext: true, SealOnRead: true}) {
		t.Fatalf("seal-on-read on: %+v %v", f, err)
	}
	set("true", "false", "")
	if f, err := FlagsFromEnv(); err != nil || f != (Flags{Write: true, AllowPlaintext: false, SealOnRead: false}) {
		t.Fatalf("after cut-over: %+v %v", f, err)
	}
	for _, bad := range [][3]string{{"false", "false", ""}, {"false", "true", "true"}, {"maybe", "", ""}, {"", "2", ""}} {
		set(bad[0], bad[1], bad[2])
		if _, err := FlagsFromEnv(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: err = %v, want ErrInvalid", bad, err)
		}
	}
}
