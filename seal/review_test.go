package seal

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests pin the fixes that came out of the review of this package.

// hangingKeys is a key service that never answers.
type hangingKeys struct{ calls atomic.Int64 }

func (h *hangingKeys) Wrap(ctx context.Context, _ Class, _ []byte) (string, error) {
	h.calls.Add(1)
	<-ctx.Done()
	return "", ctx.Err()
}

func (h *hangingKeys) Unwrap(ctx context.Context, _ Class, _ string) ([]byte, error) {
	h.calls.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

// A key service that hangs must not hold up the reading of plain objects:
// the first read waits a short, fixed time, and the next ones do not wait.
func TestSealOnReadDoesNotHoldUpReads(t *testing.T) {
	blobs := newMemBlobs()
	keys := &hangingKeys{}
	s, err := New(Options{Keys: keys, Accounts: NewMemoryAccountKeys(), AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(blobs, s, Flags{Write: true, AllowPlaintext: true, SealOnRead: true})
	if err != nil {
		t.Fatal(err)
	}
	st.SealOnReadTimeout = 150 * time.Millisecond
	var kinds []EventKind
	st.OnEvent = func(e Event) { kinds = append(kinds, e.Kind) }
	blobs.put(bucket+"/"+key, kubeconfig, "")

	start := time.Now()
	got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("first read: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("first read waited %v for the key service", d)
	}
	calls := keys.calls.Load()
	start = time.Now()
	for i := 0; i < 20; i++ {
		if got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); err != nil || !bytes.Equal(got, kubeconfig) {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("20 reads after a failure took %v: they waited for the key service again", d)
	}
	if keys.calls.Load() != calls {
		t.Fatal("the key service was called again while seal-on-read should rest")
	}
	if kinds[1] != EventSealOnReadFailed || kinds[len(kinds)-1] != EventSealOnReadSkipped {
		t.Fatalf("events: %v", kinds)
	}
	if !bytes.Equal(blobs.raw(bucket, key), kubeconfig) {
		t.Fatal("the plain object was changed although sealing failed")
	}
}

// A service that may open one class must not be able to pass its data off
// as another class.
func TestExpectedClassIsEnforced(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	path := bucket + "/" + key
	forged, err := f.sealer.SealObject(ctx, ClassCerts, acctA, path, []byte("a kubeconfig sealed with the certs key"))
	if err != nil {
		t.Fatal(err)
	}
	f.blobs.put(path, forged, "")
	if got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrWrongClass) || got != nil {
		t.Fatalf("GetOpened as kc: %q, %v", got, err)
	}
	if _, _, err := f.sealer.OpenObject(ctx, ClassKubeconfig, acctA, path, forged); !errors.Is(err, ErrWrongClass) {
		t.Fatalf("OpenObject as kc: %v", err)
	}
	if _, _, err := f.sealer.OpenObject(ctx, ClassCerts, acctA, path, forged); err != nil {
		t.Fatalf("OpenObject as its own class: %v", err)
	}
	dst := strings.ReplaceAll(acctB, "-", "") + "/kubeconfigs/copy.kubeconfig"
	if err := f.Copy(ctx, ClassKubeconfig, acctA, bucket, key, acctB, bucket, dst, ""); !errors.Is(err, ErrWrongClass) {
		t.Fatalf("Copy as kc: %v", err)
	}
	field, err := f.sealer.SealField(ctx, ClassFields, acctA, "env", "doc1", "value", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.sealer.OpenField(ctx, ClassCerts, acctA, "env", "doc1", "value", field); !errors.Is(err, ErrWrongClass) {
		t.Fatalf("OpenField as another class: %v", err)
	}
}

// Whoever can write the account key store must not be able to make a key
// they know (of another account, or a retired one) the key of an account.
func TestWrappedAccountKeyIsBoundToItsAccountAndVersion(t *testing.T) {
	t.Run("another account's key", func(t *testing.T) {
		f := newFixture(t, Options{})
		mustSeal(t, f.s, acctB, "b/k", []byte("b"))
		_, wrappedB, err := f.accounts.Active(ctx, acctB, ClassKubeconfig)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.accounts.Create(ctx, acctA, ClassKubeconfig, 0, wrappedB); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrAuth) {
			t.Fatalf("sealing for A with B's key: %v", err)
		}
	})
	t.Run("the account's own retired key", func(t *testing.T) {
		f := newFixture(t, Options{})
		mustSeal(t, f.s, acctA, pathA, []byte("a"))
		_, wrappedV1, _ := f.accounts.Active(ctx, acctA, ClassKubeconfig)
		if _, err := f.accounts.Create(ctx, acctA, ClassKubeconfig, 1, wrappedV1); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrAuth) {
			t.Fatalf("sealing with version 1 planted as version 2: %v", err)
		}
	})
	t.Run("a bare key without the binding", func(t *testing.T) {
		f := newFixture(t, Options{})
		bare, _ := f.keys.Wrap(ctx, ClassKubeconfig, make([]byte, 32))
		if _, err := f.accounts.Create(ctx, acctA, ClassKubeconfig, 0, bare); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrMalformed) {
			t.Fatalf("sealing with an unbound key: %v", err)
		}
	})
}

// A service that may not create keys seals for an account that has one,
// and fails clearly, without asking the key service, for one that has none.
func TestReadOnlyServiceNeedsAnExistingAccountKey(t *testing.T) {
	f := newFixture(t, Options{})
	readOnly, err := New(Options{Keys: f.keys, Accounts: f.accounts, NoCreate: true})
	if err != nil {
		t.Fatal(err)
	}
	wraps := f.keys.wraps.Load()
	if _, err := readOnly.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrNoAccountKey) {
		t.Fatalf("no key yet: %v", err)
	}
	if f.keys.wraps.Load() != wraps {
		t.Fatal("a read-only service asked the key service to wrap")
	}
	if _, err := readOnly.RotateAccountKey(ctx, ClassKubeconfig, acctA); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rotate from a read-only service: %v", err)
	}
	// The service that may create keys prepares the account.
	if err := f.s.EnsureAccountKey(ctx, ClassKubeconfig, acctA); err != nil {
		t.Fatal(err)
	}
	if err := f.s.EnsureAccountKey(ctx, ClassKubeconfig, acctA); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := f.accounts.Active(ctx, acctA, ClassKubeconfig); v != 1 {
		t.Fatalf("EnsureAccountKey twice made version %d", v)
	}
	blob, err := readOnly.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("from the read-only service"))
	if err != nil {
		t.Fatalf("with a key prepared: %v", err)
	}
	if got, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil || string(got) != "from the read-only service" {
		t.Fatalf("open: %v", err)
	}
	for name, err := range map[string]error{
		"bad class":   f.s.EnsureAccountKey(ctx, "KC", acctA),
		"bad account": f.s.EnsureAccountKey(ctx, ClassKubeconfig, "a/b"),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	roStore, _ := NewStore(newMemBlobs(), readOnly, DefaultFlags())
	if err := roStore.Check(ctx, ClassKubeconfig); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Check in a read-only service: %v", err)
	}
}

// Sealing in place must never put an old copy over a newer one, and must
// not run while new objects are still written plain.
func TestSealInPlaceIsOnlyConditional(t *testing.T) {
	path := bucket + "/" + key
	sealer := newFixture(t, Options{AllowPlaintext: true}).s

	blobs := newMemBlobs()
	blobs.put(path, kubeconfig, "")
	noCond, _ := NewStore(plainOnly{blobs}, sealer, Flags{Write: true, AllowPlaintext: true})
	if done, err := noCond.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrNoConditionalWrite) || done {
		t.Fatalf("storage without conditional writes: %v %v", done, err)
	}
	writeOff, _ := NewStore(blobs, sealer, DefaultFlags())
	if done, err := writeOff.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrWriteOff) || done {
		t.Fatalf("sealing off: %v %v", done, err)
	}
	if !bytes.Equal(blobs.raw(bucket, key), kubeconfig) {
		t.Fatal("a refused call changed the object")
	}

	st, _ := NewStore(blobs, sealer, Flags{Write: true, AllowPlaintext: true})
	var once sync.Once
	blobs.beforeIf = func() { once.Do(func() { blobs.put(path, []byte("newer"), "") }) }
	if done, err := st.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrChanged) || done {
		t.Fatalf("object rewritten meanwhile: %v %v", done, err)
	}
	if string(blobs.raw(bucket, key)) != "newer" {
		t.Fatal("the newer copy was overwritten")
	}
}

// A redirect must not be followed: it would carry the token, the login JWT
// and the plain account key to wherever it points.
func TestKeyServiceDoesNotFollowRedirects(t *testing.T) {
	var reached atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.Write([]byte(`{"data":{"ciphertext":"vault:v1:AAAA"},"auth":{"client_token":"t","lease_duration":60}}`))
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	for name, hc := range map[string]*http.Client{"default client": nil, "caller's client": {}} {
		ks, err := NewTransitKeyService(TransitConfig{Address: redirector.URL, Env: "test", Tokens: StaticToken("secret-token"), AllowPlainHTTP: true, HTTPClient: hc})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err == nil || !strings.Contains(err.Error(), "307") {
			t.Fatalf("%s: wrap through a redirect: %v", name, err)
		}
		file := filepath.Join(t.TempDir(), "token")
		os.WriteFile(file, []byte("projected-token"), 0o600)
		login := &JWTLogin{Address: redirector.URL, Role: "lyra", TokenFile: file, AllowPlainHTTP: true, HTTPClient: hc}
		if _, err := login.Token(ctx, ""); err == nil {
			t.Fatalf("%s: login through a redirect succeeded", name)
		}
	}
	if reached.Load() != 0 {
		t.Fatalf("the redirect target received %d requests", reached.Load())
	}
}

// Many callers turned down at the same moment cause one login.
func TestOneLoginForManyRefusedCallers(t *testing.T) {
	f := newFakeTransit(t)
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("projected-token"), 0o600)
	now := time.Now()
	login := &JWTLogin{Address: f.srv.URL, Role: "lyra", TokenFile: file, AllowPlainHTTP: true, clock: func() time.Time { return now }}
	ks, _ := NewTransitKeyService(TransitConfig{Address: f.srv.URL, Env: "test", Tokens: login, AllowPlainHTTP: true})
	if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	f.revokeAll()
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = ks.Wrap(ctx, ClassKubeconfig, []byte("k"))
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if n := f.logins.Load(); n != 2 {
		t.Fatalf("%d logins, want 2 (the first, and one after the revocation)", n)
	}
}

// A missing permission is also a 403. It must not make every call log in again.
func TestMissingPermissionDoesNotCauseLogins(t *testing.T) {
	f := newFakeTransit(t)
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("projected-token"), 0o600)
	now := time.Now()
	login := &JWTLogin{Address: f.srv.URL, Role: "lyra", TokenFile: file, AllowPlainHTTP: true, clock: func() time.Time { return now }}
	ks, _ := NewTransitKeyService(TransitConfig{Address: f.srv.URL, Env: "test", Tokens: login, AllowPlainHTTP: true})
	f.forbid.Store(true)
	for i := 0; i < 5; i++ {
		if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := f.logins.Load(); n != 1 {
		t.Fatalf("5 refused calls made %d logins, want 1", n)
	}
	// Later, one refused call costs at most one more login.
	now = now.Add(time.Minute)
	if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err == nil {
		t.Fatal("still forbidden")
	}
	if n := f.logins.Load(); n != 2 {
		t.Fatalf("%d logins, want 2", n)
	}
}

// A failed login is remembered for a moment, so callers do not queue behind
// one attempt after another; a caller that gave up itself does not count.
func TestFailedLoginIsNotRepeatedAtOnce(t *testing.T) {
	f := newFakeTransit(t)
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("not-the-right-token"), 0o600)
	now := time.Now()
	login := &JWTLogin{Address: f.srv.URL, Role: "lyra", TokenFile: file, AllowPlainHTTP: true, clock: func() time.Time { return now }}
	for i := 0; i < 4; i++ {
		if _, err := login.Token(ctx, ""); err == nil {
			t.Fatal("login with a wrong token succeeded")
		}
	}
	if n := f.logins.Load(); n != 1 {
		t.Fatalf("4 calls made %d login attempts, want 1", n)
	}
	now = now.Add(time.Minute)
	os.WriteFile(file, []byte("projected-token"), 0o600)
	if _, err := login.Token(ctx, ""); err != nil {
		t.Fatalf("after the pause: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := login.Token(cancelled, ""); !errors.Is(err, context.Canceled) && err != nil {
		t.Fatalf("a caller that gave up: %v", err)
	}
}

// An account key leaves memory when its time is up, whether or not anyone
// asks for it again.
func TestExpiredKeysAreWipedWithoutBeingAskedFor(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	c := newKeyCache(10*time.Minute, 1000, func() time.Time { return now })
	c.put(acctA, ClassKubeconfig, 1, bytes.Repeat([]byte{0xAB}, 32))
	held := c.entries[cacheID(acctA, ClassKubeconfig, 1)].key // the cache's own copy
	now = now.Add(11 * time.Minute)
	c.put(acctB, ClassKubeconfig, 1, bytes.Repeat([]byte{0xCD}, 32)) // someone else's activity
	if _, still := c.entries[cacheID(acctA, ClassKubeconfig, 1)]; still {
		t.Fatal("the expired key is still in the cache")
	}
	if !bytes.Equal(held, make([]byte, 32)) {
		t.Fatal("the expired key was dropped but not wiped")
	}
	if _, ok := c.get(acctB, ClassKubeconfig, 1); !ok {
		t.Fatal("a key that has not expired was removed")
	}
}

// Data that was sealed is never written plain by a copy, even in the
// roll-back mode in which new objects are written plain.
func TestCopyNeverWritesSealedDataPlain(t *testing.T) {
	w := newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	if err := w.PutSealed(ctx, ClassKubeconfig, acctA, bucket, key, kubeconfig, ""); err != nil {
		t.Fatal(err)
	}
	rollback, err := NewStore(w.blobs, w.sealer, DefaultFlags())
	if err != nil {
		t.Fatal(err)
	}
	dst := strings.ReplaceAll(acctB, "-", "") + "/kubeconfigs/shared.kubeconfig"
	if err := rollback.Copy(ctx, ClassKubeconfig, acctA, bucket, key, acctB, bucket, dst, ""); err != nil {
		t.Fatal(err)
	}
	if !IsSealedObject(w.blobs.raw(bucket, dst)) {
		t.Fatal("a sealed object was copied out as plain text")
	}
	if got, err := rollback.GetOpened(ctx, ClassKubeconfig, acctB, bucket, dst); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("the copy does not open for its new owner: %v", err)
	}
	// A plain source is still copied plain while sealing is off.
	w.blobs.put(bucket+"/plain-src", []byte("plain"), "")
	if err := rollback.Copy(ctx, ClassKubeconfig, acctA, bucket, "plain-src", acctB, bucket, "plain-dst", ""); err != nil {
		t.Fatal(err)
	}
	if string(w.blobs.raw(bucket, "plain-dst")) != "plain" {
		t.Fatal("plain copy changed")
	}
}

// misnumbering is an account key store that numbers versions wrongly.
type misnumbering struct {
	*MemoryAccountKeys
	active, created int
}

func (m misnumbering) Active(ctx context.Context, account string, class Class) (int, string, error) {
	v, w, err := m.MemoryAccountKeys.Active(ctx, account, class)
	if err == nil {
		v = m.active
	}
	return v, w, err
}

func (m misnumbering) Create(ctx context.Context, account string, class Class, after int, wrapped string) (int, error) {
	_, err := m.MemoryAccountKeys.Create(ctx, account, class, after, wrapped)
	return m.created, err
}

// A store that returns impossible version numbers must be refused before
// anything is sealed that could never be opened.
func TestBrokenAccountKeyStoreIsRefused(t *testing.T) {
	ks := staticKeys(t)
	s, _ := New(Options{Keys: ks, Accounts: misnumbering{NewMemoryAccountKeys(), 0, 7}})
	if _, err := s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("first key numbered 7: %v", err)
	}
	s, _ = New(Options{Keys: ks, Accounts: misnumbering{NewMemoryAccountKeys(), 0, 1}})
	if _, err := s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("active version 0: %v", err)
	}
}

// With AccountOf set, a caller that names the wrong account is refused
// before anything is read, written or sealed.
func TestAccountOfRefusesTheWrongAccount(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: true, SealOnRead: true}, true)
	f.AccountOf = func(_, key string) string { first, _, _ := strings.Cut(key, "/"); return first }
	f.blobs.put(bucket+"/"+key, kubeconfig, "")

	if got, err := f.GetOpened(ctx, ClassKubeconfig, acctB, bucket, key); !errors.Is(err, ErrWrongAccount) || got != nil {
		t.Fatalf("read as another account: %v", err)
	}
	if err := f.PutSealed(ctx, ClassKubeconfig, acctB, bucket, key, []byte("x"), ""); !errors.Is(err, ErrWrongAccount) {
		t.Fatalf("write as another account: %v", err)
	}
	if _, err := f.SealInPlace(ctx, ClassKubeconfig, acctB, bucket, key); !errors.Is(err, ErrWrongAccount) {
		t.Fatalf("seal in place as another account: %v", err)
	}
	if !bytes.Equal(f.blobs.raw(bucket, key), kubeconfig) {
		t.Fatal("a refused call changed the object")
	}
	if err := f.PutSealed(ctx, ClassKubeconfig, acctA, bucket, "no-account-here", []byte("x"), ""); !errors.Is(err, ErrWrongAccount) {
		t.Fatalf("a key that names no account: %v", err)
	}
	// The owner, in either spelling of its id, is served; the object is sealed for it.
	if got, err := f.GetOpened(ctx, ClassKubeconfig, strings.ReplaceAll(acctA, "-", ""), bucket, key); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read as the owner: %v", err)
	}
	if info, err := InspectObject(f.blobs.raw(bucket, key)); err != nil || info.Account != acctA {
		t.Fatalf("sealed for %q, %v", info.Account, err)
	}
}

// The in-memory account key store loses every key at restart.
func TestMemoryAccountKeysRefusedInRealEnvironments(t *testing.T) {
	ks := staticKeys(t)
	t.Setenv("R2_BUCKET_ENV", "prod")
	if _, err := New(Options{Keys: ks, Accounts: NewMemoryAccountKeys()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}
