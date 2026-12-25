package seal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	acctA = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	acctB = "f0e1d2c3-b4a5-4968-8776-655443322110"
	pathA = "test-clusters/0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d/kubeconfigs/one_lyrid-admin.kubeconfig"
)

var ctx = context.Background()

// countingKeys counts calls to the key service.
type countingKeys struct {
	KeyService
	wraps, unwraps atomic.Int64
}

func (c *countingKeys) Wrap(ctx context.Context, class Class, p []byte) (string, error) {
	c.wraps.Add(1)
	return c.KeyService.Wrap(ctx, class, p)
}

func (c *countingKeys) Unwrap(ctx context.Context, class Class, w string) ([]byte, error) {
	c.unwraps.Add(1)
	return c.KeyService.Unwrap(ctx, class, w)
}

func staticKeys(t testing.TB) *StaticKeyService {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	ks, err := NewStaticKeyService(key)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

type fixture struct {
	s        *Sealer
	keys     *countingKeys
	accounts *MemoryAccountKeys
	clock    *time.Time
}

func newFixture(t testing.TB, o Options) *fixture {
	t.Helper()
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	f := &fixture{keys: &countingKeys{KeyService: staticKeys(t)}, accounts: NewMemoryAccountKeys(), clock: &now}
	o.Keys, o.Accounts = f.keys, f.accounts
	o.Now = func() time.Time { return *f.clock }
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	return f
}

func mustSeal(t testing.TB, s *Sealer, account, path string, plain []byte) []byte {
	t.Helper()
	blob, err := s.SealObject(ctx, ClassKubeconfig, account, path, plain)
	if err != nil {
		t.Fatalf("SealObject: %v", err)
	}
	return blob
}

func TestObjectRoundTrip(t *testing.T) {
	f := newFixture(t, Options{})
	for _, size := range []int{0, 1, 15, 16, 17, 4096, 1 << 20} {
		plain := make([]byte, size)
		rand.Read(plain)
		blob := mustSeal(t, f.s, acctA, pathA, plain)
		if !IsSealedObject(blob) {
			t.Fatalf("size %d: result does not carry the marker", size)
		}
		if size > 32 && bytes.Contains(blob, plain[:32]) {
			t.Fatalf("size %d: plain bytes visible in sealed object", size)
		}
		got, wasSealed, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob)
		if err != nil || !wasSealed || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: open: sealed=%v err=%v equal=%v", size, wasSealed, err, bytes.Equal(got, plain))
		}
	}
}

func TestObjectSealsDifferEachTime(t *testing.T) {
	f := newFixture(t, Options{})
	a := mustSeal(t, f.s, acctA, pathA, []byte("same"))
	b := mustSeal(t, f.s, acctA, pathA, []byte("same"))
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same content are identical")
	}
}

func TestObjectInfo(t *testing.T) {
	f := newFixture(t, Options{})
	info, err := InspectObject(mustSeal(t, f.s, acctA, pathA, []byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	want := ObjectInfo{Version: 1, Algorithm: "A256GCM", Class: ClassKubeconfig, Account: acctA, KeyVersion: 1, Created: "2026-12-24T00:00:00Z"}
	if info != want {
		t.Fatalf("info = %+v, want %+v", info, want)
	}
}

func TestObjectWrongPath(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("secret"))
	for _, p := range []string{pathA + "x", "other-bucket/" + pathA, pathA[:len(pathA)-1]} {
		if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, p, blob); !errors.Is(err, ErrAuth) {
			t.Fatalf("path %q: err = %v, want ErrAuth", p, err)
		}
	}
}

func TestObjectWrongAccount(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("secret"))
	mustSeal(t, f.s, acctB, "p", []byte("other")) // account B has a key of its own
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctB, pathA, blob); !errors.Is(err, ErrWrongAccount) {
		t.Fatalf("err = %v, want ErrWrongAccount", err)
	}
}

// An attacker who can write to the bucket and to the key store must not be
// able to make account B open an object of account A by editing the header.
func TestObjectHeaderRewriteDoesNotMoveItToAnotherAccount(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("secret of A"))
	mustSeal(t, f.s, acctB, "p", []byte("other"))
	forged := bytes.Replace(blob, []byte(acctA), []byte(acctB), 1)
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctB, pathA, forged); !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

func TestObjectAccountSpelling(t *testing.T) {
	f := newFixture(t, Options{})
	bare := "0A1B2C3D4E5F4A6B8C7D9E0F1A2B3C4D"
	blob := mustSeal(t, f.s, bare, pathA, []byte("secret"))
	info, _ := InspectObject(blob)
	if info.Account != acctA {
		t.Fatalf("header account = %q, want the dashed lower-case form", info.Account)
	}
	for _, spelling := range []string{acctA, bare, " " + acctA + " "} {
		if got, _, err := f.s.OpenObject(ctx, ClassKubeconfig, spelling, pathA, blob); err != nil || string(got) != "secret" {
			t.Fatalf("spelling %q: %v", spelling, err)
		}
	}
	if f.keys.wraps.Load() != 1 {
		t.Fatalf("spellings of one account created %d keys", f.keys.wraps.Load())
	}
}

func TestObjectTruncated(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("a kubeconfig"))
	for n := len(objectMagic); n < len(blob); n++ {
		if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob[:n]); err == nil {
			t.Fatalf("object cut to %d of %d bytes opened", n, len(blob))
		}
	}
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, append(append([]byte{}, blob...), 0)); !errors.Is(err, ErrAuth) {
		t.Fatalf("object with a byte added: err = %v, want ErrAuth", err)
	}
}

func TestObjectEveryBitFlipIsDetected(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("a kubeconfig"))
	for i := range blob {
		for bit := 0; bit < 8; bit++ {
			mod := append([]byte{}, blob...)
			mod[i] ^= 1 << bit
			got, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, mod)
			if err == nil && i >= len(objectMagic) {
				t.Fatalf("flip of byte %d bit %d was not detected (got %q)", i, bit, got)
			}
			if i < len(objectMagic) && !errors.Is(err, ErrPlaintext) {
				// Without the marker it is plain data, and plain data is not allowed here.
				t.Fatalf("flip in the marker: err = %v, want ErrPlaintext", err)
			}
		}
	}
}

func rebuildHeader(t *testing.T, blob []byte, edit func(h map[string]any)) []byte {
	t.Helper()
	hlen := int(binary.BigEndian.Uint32(blob[8:12]))
	var h map[string]any
	if err := json.Unmarshal(blob[12:12+hlen], &h); err != nil {
		t.Fatal(err)
	}
	edit(h)
	nh, _ := json.Marshal(h)
	out := append([]byte{}, blob[:8]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(nh)))
	out = append(out, nh...)
	return append(out, blob[12+hlen:]...)
}

func TestObjectUnknownVersionAndAlgorithm(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("x"))
	v2 := rebuildHeader(t, blob, func(h map[string]any) { h["v"] = 2 })
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, v2); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v=2: err = %v, want ErrUnsupported", err)
	}
	alg := rebuildHeader(t, blob, func(h map[string]any) { h["alg"] = "A128GCM" })
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, alg); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("alg: err = %v, want ErrUnsupported", err)
	}
}

func TestObjectMalformed(t *testing.T) {
	f := newFixture(t, Options{})
	big := append([]byte(objectMagic), 0xff, 0xff, 0xff, 0xff)
	notJSON := append(append([]byte(objectMagic), 0, 0, 0, 4), bytes.Repeat([]byte("x"), 64)...)
	for name, blob := range map[string][]byte{"marker only": []byte(objectMagic), "huge header": big, "header not JSON": notJSON} {
		if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
	buf := make([]byte, 300)
	for i := 0; i < 3000; i++ {
		rand.Read(buf)
		copy(buf, objectMagic)
		if i%2 == 0 {
			binary.BigEndian.PutUint32(buf[8:], uint32(i%200))
		}
		if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, buf); err == nil {
			t.Fatal("random bytes opened")
		}
	}
}

func TestObjectPlaintext(t *testing.T) {
	kubeconfig := []byte("apiVersion: v1\nkind: Config\n")
	allow := newFixture(t, Options{AllowPlaintext: true})
	got, wasSealed, err := allow.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, kubeconfig)
	if err != nil || wasSealed || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("plain allowed: sealed=%v err=%v", wasSealed, err)
	}
	if allow.keys.unwraps.Load()+allow.keys.wraps.Load() != 0 {
		t.Fatal("reading a plain object called the key service")
	}
	deny := newFixture(t, Options{})
	if _, _, err := deny.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, kubeconfig); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("plain refused: err = %v, want ErrPlaintext", err)
	}
}

func TestObjectArguments(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("x"))
	if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, blob); !errors.Is(err, ErrAlreadySealed) {
		t.Fatalf("sealing sealed data: %v", err)
	}
	if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, make([]byte, MaxObjectSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("too large: %v", err)
	}
	for name, call := range map[string]func() error{
		"empty account": func() error { _, err := f.s.SealObject(ctx, ClassKubeconfig, "", pathA, nil); return err },
		"bad account":   func() error { _, err := f.s.SealObject(ctx, ClassKubeconfig, "a/b", pathA, nil); return err },
		"empty path":    func() error { _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, "", nil); return err },
		"bad class":     func() error { _, err := f.s.SealObject(ctx, "KC", acctA, pathA, nil); return err },
		"open no path":  func() error { _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, "", blob); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	f := newFixture(t, Options{})
	old := mustSeal(t, f.s, acctA, pathA, []byte("old"))
	// Rotate: a new key becomes the active one.
	if v, err := f.s.RotateAccountKey(ctx, ClassKubeconfig, acctA); err != nil || v != 2 {
		t.Fatalf("rotate: v=%d err=%v", v, err)
	}
	if _, err := f.s.RotateAccountKey(ctx, ClassKubeconfig, acctB); !errors.Is(err, ErrNoAccountKey) {
		t.Fatalf("rotating an account that has no key: %v", err)
	}
	fresh := mustSeal(t, f.s, acctA, pathA, []byte("new"))
	if info, _ := InspectObject(fresh); info.KeyVersion != 2 {
		t.Fatalf("new object uses key v%d, want 2", info.KeyVersion)
	}
	for want, blob := range map[string][]byte{"old": old, "new": fresh} {
		if got, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil || string(got) != want {
			t.Fatalf("%s object: %q %v", want, got, err)
		}
	}
}

func TestDestroyedKey(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("to be erased"))
	f.accounts.Destroy(acctA)
	f.s.Forget(acctA)
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("open after destroy: err = %v, want ErrKeyDestroyed", err)
	}
	if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("seal after destroy: err = %v, want ErrKeyDestroyed", err)
	}
}

func TestAnotherKeyServiceCannotOpen(t *testing.T) {
	f := newFixture(t, Options{})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("secret"))
	other, _ := New(Options{Keys: staticKeys(t), Accounts: f.accounts})
	if _, _, err := other.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err == nil {
		t.Fatal("a different root key opened the object")
	}
}

func TestCacheAsksKeyServiceOncePerAccount(t *testing.T) {
	f := newFixture(t, Options{})
	var blobs [][]byte
	for i := 0; i < 50; i++ {
		blobs = append(blobs, mustSeal(t, f.s, acctA, fmt.Sprintf("b/%d", i), []byte("x")))
	}
	for i, b := range blobs {
		if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, fmt.Sprintf("b/%d", i), b); err != nil {
			t.Fatal(err)
		}
	}
	// One wrap and one verifying unwrap when the key was created; nothing after.
	if w, u := f.keys.wraps.Load(), f.keys.unwraps.Load(); w != 1 || u != 1 {
		t.Fatalf("100 operations made %d wraps and %d unwraps, want 1 and 1", w, u)
	}
}

func TestCacheExpiresAndIsBounded(t *testing.T) {
	f := newFixture(t, Options{CacheTTL: time.Minute, CacheSize: 3})
	blob := mustSeal(t, f.s, acctA, pathA, []byte("x"))
	before := f.keys.unwraps.Load()
	*f.clock = f.clock.Add(61 * time.Second)
	if _, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil {
		t.Fatal(err)
	}
	if f.keys.unwraps.Load() != before+1 {
		t.Fatal("expired key was not fetched again")
	}
	for i := 0; i < 10; i++ {
		mustSeal(t, f.s, fmt.Sprintf("acct-%d", i), "p", []byte("x"))
	}
	if n := f.s.cache.len(); n > 3 {
		t.Fatalf("cache holds %d keys, limit is 3", n)
	}
	long, _ := New(Options{Keys: f.keys, Accounts: f.accounts, CacheTTL: time.Hour})
	if long.cache.ttl != DefaultCacheTTL {
		t.Fatalf("cache time %v was not cut to %v", long.cache.ttl, DefaultCacheTTL)
	}
}

func TestCacheHandsOutCopies(t *testing.T) {
	c := newKeyCache(time.Minute, 10, time.Now)
	key := bytes.Repeat([]byte{7}, 32)
	c.put("a", "kc", 1, key)
	wipe(key) // the caller wipes its own slice
	got, ok := c.get("a", "kc", 1)
	if !ok || got[0] != 7 {
		t.Fatal("cache shared the caller's slice")
	}
	wipe(got)
	again, _ := c.get("a", "kc", 1)
	if again[0] != 7 {
		t.Fatal("cache handed out its own slice")
	}
}

func TestFirstKeyRace(t *testing.T) {
	f := newFixture(t, Options{})
	const n = 24
	blobs := make([][]byte, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, fmt.Sprintf("b/%d", i), []byte{byte(i)})
			if err != nil {
				t.Errorf("seal %d: %v", i, err)
			}
			blobs[i] = b
		}(i)
	}
	wg.Wait()
	if _, _, err := f.accounts.Active(ctx, acctA, ClassKubeconfig); err != nil {
		t.Fatal(err)
	}
	if _, err := f.accounts.Get(ctx, acctA, ClassKubeconfig, 2); !errors.Is(err, ErrNoAccountKey) {
		t.Fatal("the race created more than one key version")
	}
	for i, b := range blobs {
		got, _, err := f.s.OpenObject(ctx, ClassKubeconfig, acctA, fmt.Sprintf("b/%d", i), b)
		if err != nil || len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("object %d does not open: %v", i, err)
		}
	}
}

func TestNoCreate(t *testing.T) {
	f := newFixture(t, Options{NoCreate: true})
	if _, err := f.s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); !errors.Is(err, ErrNoAccountKey) {
		t.Fatalf("err = %v, want ErrNoAccountKey", err)
	}
}

// brokenKeys wraps, but what it wraps does not unwrap to the same key.
type brokenKeys struct{ KeyService }

func (b brokenKeys) Unwrap(ctx context.Context, class Class, w string) ([]byte, error) {
	return make([]byte, 32), nil
}

func TestNewKeyIsVerifiedBeforeUse(t *testing.T) {
	accounts := NewMemoryAccountKeys()
	s, _ := New(Options{Keys: brokenKeys{staticKeys(t)}, Accounts: accounts})
	if _, err := s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("x")); err == nil {
		t.Fatal("sealed with a key that does not unwrap")
	}
	if _, _, err := accounts.Active(ctx, acctA, ClassKubeconfig); !errors.Is(err, ErrNoAccountKey) {
		t.Fatal("a key that does not unwrap was stored")
	}
}

func TestCanonicalAccount(t *testing.T) {
	for in, want := range map[string]string{
		"0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d":     acctA,
		"0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D": acctA,
		"  " + acctA + "\n":                    acctA,
		"not-a-uuid":                           "not-a-uuid",
		"0a1b2c3d4e5f4a6b8c7d9e0f1a2b3czz":     "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3czz",
	} {
		if got := CanonicalAccount(in); got != want {
			t.Errorf("CanonicalAccount(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- format pinning ----------------------------------------------------

// seqReader gives 0,1,2,... so that a seal is reproducible.
type seqReader struct{ n byte }

func (r *seqReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.n
		r.n++
	}
	return len(p), nil
}

// hexKeys "wraps" by writing the key in hex. Reproducible, and only for this test.
type hexKeys struct{}

func (hexKeys) Wrap(_ context.Context, _ Class, p []byte) (string, error) {
	return hex.EncodeToString(p), nil
}
func (hexKeys) Unwrap(_ context.Context, _ Class, w string) ([]byte, error) {
	return hex.DecodeString(w)
}

// These two values pin the stored formats. If this test fails, the change
// breaks every object and field already sealed: do not update the values,
// add a new format version instead.
const (
	goldenObject = "4c59525345414c31000000d87b2276223a312c22616c67223a224132353647434d222c22636c617373223a226b63222c226163636f756e74223a2230613162326333642d346535662d346136622d386337642d396530663161326233633464222c22616b76223a312c227764656b223a225145464351305246526b64495355704c7770694d4141495a6f53546c3754306474306b3964456e3359472b4441446b555433353033717375302b532b4b6330373334564279624259412b34516d37384c222c2263726561746564223a22323032362d31322d32345430303a30303a30305a227d4c4d4e4f5051525354555657aab827a56af1bf663cb92992bf9cf5029e27e316262f410ec2d1c90b82892490f5"
	goldenField  = "lyrseal:v1:fields:1:ADxAQUJDREVGR0hJSkvCmIwAAhmhJOXtPR23ST10Sfdgb4MAORRPfnTeqy7T5KqpzbNK9pfSLeXru5m4+EhMTU5PUFFSU1RVVlequCelavG/ayC+IJW33bk/SK+cHULFgtMH/Z4I"
)

func goldenSealer() *Sealer {
	s, _ := New(Options{Keys: hexKeys{}, Accounts: NewMemoryAccountKeys(), Rand: &seqReader{},
		Now: func() time.Time { return time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC) }})
	return s
}

func TestGoldenFormats(t *testing.T) {
	blob, err := goldenSealer().SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("golden kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(blob); got != goldenObject {
		t.Errorf("object format changed:\n got %s\nwant %s", got, goldenObject)
	}
	field, err := goldenSealer().SealField(ctx, ClassFields, acctA, "env", "doc1", "value", "golden field")
	if err != nil {
		t.Fatal(err)
	}
	if field != goldenField {
		t.Errorf("field format changed:\n got %s\nwant %s", field, goldenField)
	}
	// And the pinned values still open.
	s := goldenSealer()
	s.SealObject(ctx, ClassKubeconfig, acctA, "warm-up", nil) // recreate the same account key
	raw, _ := hex.DecodeString(goldenObject)
	if got, _, err := s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, raw); err != nil || string(got) != "golden kubeconfig" {
		t.Errorf("pinned object does not open: %q %v", got, err)
	}
}
