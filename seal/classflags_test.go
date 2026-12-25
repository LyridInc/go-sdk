package seal

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const (
	certBucket = "test-certs"
	certKey    = "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d/*.example.test/2026-01-02 03:04:05 +0000 UTC/example.test.key"
)

var certPEM = []byte("-----BEGIN PRIVATE KEY-----\nbm90IGEgcmVhbCBrZXk=\n-----END PRIVATE KEY-----\n")

// Certificates can be sealed while kubeconfigs are still written plain:
// their readers are different services.
func TestOneClassCanBeSwitchedOnAlone(t *testing.T) {
	f := newStore(t, DefaultFlags(), true)
	if err := f.SetClassFlags(ClassCerts, Flags{Write: true, AllowPlaintext: true, SealOnRead: true}); err != nil {
		t.Fatal(err)
	}
	if f.FlagsFor(ClassCerts).Write != true || f.FlagsFor(ClassKubeconfig) != DefaultFlags() || f.Flags() != DefaultFlags() {
		t.Fatal("class switches leaked into another class")
	}

	// A plain certificate key from before, and a plain kubeconfig.
	f.blobs.put(certBucket+"/"+certKey, certPEM, "")
	f.blobs.put(bucket+"/"+key, kubeconfig, "")

	got, err := f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey)
	if err != nil || !bytes.Equal(got, certPEM) {
		t.Fatalf("read of a plain certificate key: %v", err)
	}
	if !IsSealedObject(f.blobs.raw(certBucket, certKey)) {
		t.Fatal("the certificate key was not sealed after it was read")
	}
	if got, err = f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); err != nil || !bytes.Equal(got, certPEM) {
		t.Fatalf("read of the sealed certificate key: %v", err)
	}

	got, err = f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key)
	if err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read of a plain kubeconfig: %v", err)
	}
	if !bytes.Equal(f.blobs.raw(bucket, key), kubeconfig) {
		t.Fatal("a kubeconfig was changed although only certificates are switched on")
	}

	// Writes follow the same rule.
	if err := f.PutSealed(ctx, ClassKubeconfig, acctA, bucket, "k2", kubeconfig, ""); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.blobs.raw(bucket, "k2"), kubeconfig) {
		t.Fatal("a kubeconfig was sealed although only certificates are switched on")
	}
	if err := f.PutSealed(ctx, ClassCerts, acctA, certBucket, "c2", certPEM, ""); err != nil {
		t.Fatal(err)
	}
	if !IsSealedObject(f.blobs.raw(certBucket, "c2")) {
		t.Fatal("a certificate was written plain although certificates are switched on")
	}

	// And so does sealing in place.
	if _, err := f.SealInPlace(ctx, ClassKubeconfig, acctA, bucket, key); !errors.Is(err, ErrWriteOff) {
		t.Fatalf("sealing a kubeconfig in place: want ErrWriteOff, got %v", err)
	}
}

func TestClassFlagsAreChecked(t *testing.T) {
	noSealer := newStore(t, DefaultFlags(), false)
	if err := noSealer.SetClassFlags(ClassCerts, Flags{Write: true, AllowPlaintext: true}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("sealing a class without a key service: want ErrNotConfigured, got %v", err)
	}
	f := newStore(t, DefaultFlags(), true)
	if err := f.SetClassFlags(ClassCerts, Flags{SealOnRead: true, AllowPlaintext: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("seal on read without write: want ErrInvalid, got %v", err)
	}
	if err := f.SetClassFlags("Not A Class", DefaultFlags()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad class: want ErrInvalid, got %v", err)
	}
}

// One class can also stay behind while the others are final.
func TestOneClassCanStillAcceptPlain(t *testing.T) {
	f := newStore(t, Flags{Write: true, AllowPlaintext: false}, true)
	if err := f.SetClassFlags(ClassKubeconfig, DefaultFlags()); err != nil {
		t.Fatal(err)
	}
	f.blobs.put(certBucket+"/"+certKey, certPEM, "")
	f.blobs.put(bucket+"/"+key, kubeconfig, "")
	if _, err := f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("plain certificate after cut-over: want ErrPlaintext, got %v", err)
	}
	if got, err := f.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("plain kubeconfig: %v", err)
	}
}

func TestFlagsFromEnvFor(t *testing.T) {
	clearSealEnv(t)
	if f, err := FlagsFromEnvFor(ClassCerts); err != nil || f != DefaultFlags() {
		t.Fatalf("nothing set: %+v, %v", f, err)
	}

	// The general switch is the default of every class.
	t.Setenv("SEAL_WRITE", "true")
	if f, err := FlagsFromEnvFor(ClassCerts); err != nil || f != (Flags{Write: true, AllowPlaintext: true}) {
		t.Fatalf("general write: %+v, %v", f, err)
	}
	// A class can switch it back off.
	t.Setenv("SEAL_WRITE_KC", "false")
	if f, err := FlagsFromEnvFor(ClassKubeconfig); err != nil || f != DefaultFlags() {
		t.Fatalf("kubeconfigs held back: %+v, %v", f, err)
	}
	if f, err := FlagsFromEnvFor(ClassCerts); err != nil || !f.Write {
		t.Fatalf("certificates must not follow SEAL_WRITE_KC: %+v, %v", f, err)
	}

	// Or be the only one that is on.
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE_CERTS", "true")
	t.Setenv("SEAL_ON_READ_CERTS", "true")
	if f, err := FlagsFromEnvFor(ClassCerts); err != nil || f != (Flags{Write: true, AllowPlaintext: true, SealOnRead: true}) {
		t.Fatalf("certificates only: %+v, %v", f, err)
	}
	if f, err := FlagsFromEnvFor(ClassKubeconfig); err != nil || f != DefaultFlags() {
		t.Fatalf("kubeconfigs must be untouched: %+v, %v", f, err)
	}
	if f, err := FlagsFromEnv(); err != nil || f != DefaultFlags() {
		t.Fatalf("the general switches must be untouched: %+v, %v", f, err)
	}

	// Combinations that cannot work are refused per class too.
	clearSealEnv(t)
	t.Setenv("SEAL_ON_READ_CERTS", "true")
	if _, err := FlagsFromEnvFor(ClassCerts); !errors.Is(err, ErrInvalid) {
		t.Fatalf("seal on read without write: want ErrInvalid, got %v", err)
	}
	clearSealEnv(t)
	t.Setenv("SEAL_ALLOW_PLAINTEXT_CERTS", "false")
	if _, err := FlagsFromEnvFor(ClassCerts); !errors.Is(err, ErrInvalid) {
		t.Fatalf("refusing plain while writing plain: want ErrInvalid, got %v", err)
	}
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE_CERTS", "maybe")
	if _, err := FlagsFromEnvFor(ClassCerts); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad value: want ErrInvalid, got %v", err)
	}
}

func TestStoreFromEnvReadsClassSwitches(t *testing.T) {
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE_CERTS", "true")

	// No key service: a configuration that cannot work stops the service.
	if _, err := StoreFromEnv(newMemBlobs(), nil, false); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("class switched on without a key service: want ErrNotConfigured, got %v", err)
	}

	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	blob := newMemBlobs()
	st, err := StoreFromEnv(blob, NewMemoryAccountKeys(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !st.FlagsFor(ClassCerts).Write || st.FlagsFor(ClassKubeconfig).Write || st.Flags().Write {
		t.Fatalf("switches: certs %+v, kc %+v, general %+v", st.FlagsFor(ClassCerts), st.FlagsFor(ClassKubeconfig), st.Flags())
	}
	ctx := context.Background()
	if err := st.PutSealed(ctx, ClassCerts, acctA, certBucket, certKey, certPEM, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSealed(ctx, ClassKubeconfig, acctA, bucket, key, kubeconfig, ""); err != nil {
		t.Fatal(err)
	}
	if !IsSealedObject(blob.raw(certBucket, certKey)) || IsSealedObject(blob.raw(bucket, key)) {
		t.Fatal("only the certificate should be sealed")
	}

	t.Setenv("SEAL_ON_READ_INFRA", "true") // without SEAL_WRITE_INFRA
	if _, err := StoreFromEnv(newMemBlobs(), NewMemoryAccountKeys(), false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad class switch must stop the service: got %v", err)
	}
}

// oldCode stands for an encryption a service used before this package.
func oldEncode(plain []byte) []byte { return append([]byte("OLD1"), bytes.ToUpper(plain)...) }

func oldDecode(_ context.Context, _ Class, _, _, _ string, stored []byte) ([]byte, error) {
	if !bytes.HasPrefix(stored, []byte("OLD1")) {
		return nil, errors.New("not in the old encryption")
	}
	return bytes.ToLower(stored[4:]), nil
}

// An object in an older encryption is read through the Legacy hook, and
// when it is sealed it is the plain content that is sealed, not the old
// ciphertext.
func TestLegacyObjectsAreReadAndThenSealed(t *testing.T) {
	plain := []byte("certificate and key of a custom domain")
	old := oldEncode(plain)

	// Default switches: read through the hook, nothing is written.
	f := newStore(t, DefaultFlags(), false)
	f.Legacy = oldDecode
	f.blobs.put(certBucket+"/"+certKey, old, "")
	got, err := f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read of an old object: %q, %v", got, err)
	}
	if !bytes.Equal(f.blobs.raw(certBucket, certKey), old) || f.blobs.puts != 1 {
		t.Fatal("a default read changed the stored object")
	}

	// Sealing on read replaces the old encryption.
	f = newStore(t, Flags{Write: true, AllowPlaintext: true, SealOnRead: true}, true)
	f.Legacy = oldDecode
	f.blobs.put(certBucket+"/"+certKey, old, "")
	if got, err = f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read of an old object: %q, %v", got, err)
	}
	stored := f.blobs.raw(certBucket, certKey)
	if !IsSealedObject(stored) {
		t.Fatal("the old object was not sealed after it was read")
	}
	opened, wasSealed, err := f.sealer.OpenObject(ctx, ClassCerts, acctA, certBucket+"/"+certKey, stored)
	if err != nil || !wasSealed || !bytes.Equal(opened, plain) {
		t.Fatalf("the sealed object must hold the plain content, not the old ciphertext: %q, %v", opened, err)
	}
	if got, err = f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read of the sealed object: %q, %v", got, err)
	}

	// So does sealing in place.
	f = newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	f.Legacy = oldDecode
	f.blobs.put(certBucket+"/"+certKey, old, "")
	if sealedNow, err := f.SealInPlace(ctx, ClassCerts, acctA, certBucket, certKey); err != nil || !sealedNow {
		t.Fatalf("seal in place: %v, %v", sealedNow, err)
	}
	if got, err = f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read after sealing in place: %q, %v", got, err)
	}

	// An object the hook cannot read is an error, and it is left alone.
	f = newStore(t, Flags{Write: true, AllowPlaintext: true, SealOnRead: true}, true)
	f.Legacy = oldDecode
	f.blobs.put(certBucket+"/"+certKey, []byte("something else"), "")
	if _, err := f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); err == nil {
		t.Fatal("an unreadable old object was returned")
	}
	if _, err := f.SealInPlace(ctx, ClassCerts, acctA, certBucket, certKey); err == nil {
		t.Fatal("an unreadable old object was sealed")
	}
	if string(f.blobs.raw(certBucket, certKey)) != "something else" {
		t.Fatal("an unreadable old object was changed")
	}

	// After the cut-over only sealed objects are accepted.
	f = newStore(t, Flags{Write: true, AllowPlaintext: false}, true)
	f.Legacy = oldDecode
	f.blobs.put(certBucket+"/"+certKey, old, "")
	if _, err := f.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("old object after cut-over: want ErrPlaintext, got %v", err)
	}

	// Copy does not guess what to do with one.
	f = newStore(t, Flags{Write: true, AllowPlaintext: true}, true)
	f.Legacy = oldDecode
	f.blobs.put(certBucket+"/"+certKey, old, "")
	if err := f.Copy(ctx, ClassCerts, acctA, certBucket, certKey, acctA, certBucket, "copy", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("copy of an old object: want ErrInvalid, got %v", err)
	}
}

// A service that may not create account keys meets an account without one.
// That is a fault of this account only: the next account must still be
// sealed on read.
func TestMissingAccountKeyDoesNotPauseSealingOnRead(t *testing.T) {
	accounts := NewMemoryAccountKeys()
	keys, err := NewStaticKeyService(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	creator, err := New(Options{Keys: keys, Accounts: accounts})
	if err != nil {
		t.Fatal(err)
	}
	if err := creator.EnsureAccountKey(ctx, ClassCerts, acctB); err != nil {
		t.Fatal(err)
	}
	reader, err := New(Options{Keys: keys, Accounts: accounts, NoCreate: true})
	if err != nil {
		t.Fatal(err)
	}
	blobs := newMemBlobs()
	st, err := NewStore(blobs, reader, Flags{Write: true, AllowPlaintext: true, SealOnRead: true})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []EventKind
	st.OnEvent = func(e Event) { kinds = append(kinds, e.Kind) }

	const keyA, keyB = "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d/a.key", "f0e1d2c3b4a549688776655443322110/b.key"
	blobs.put(certBucket+"/"+keyA, certPEM, "")
	blobs.put(certBucket+"/"+keyB, certPEM, "")

	if got, err := st.GetOpened(ctx, ClassCerts, acctA, certBucket, keyA); err != nil || !bytes.Equal(got, certPEM) {
		t.Fatalf("read for the account without a key: %v", err)
	}
	if IsSealedObject(blobs.raw(certBucket, keyA)) {
		t.Fatal("sealed for an account that has no key")
	}
	if got, err := st.GetOpened(ctx, ClassCerts, acctB, certBucket, keyB); err != nil || !bytes.Equal(got, certPEM) {
		t.Fatalf("read for the account with a key: %v", err)
	}
	if !IsSealedObject(blobs.raw(certBucket, keyB)) {
		t.Fatalf("the second account was not sealed on read; events: %v", kinds)
	}
}

// Holding one class back while the general switches are fully on must work:
// the class that is held back keeps accepting plain objects and is not
// sealed on read.
func TestHeldBackClassDoesNotInheritWhatNeedsSealing(t *testing.T) {
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE", "true")
	t.Setenv("SEAL_ON_READ", "true")
	t.Setenv("SEAL_WRITE_CERTS", "false")
	if f, err := FlagsFromEnvFor(ClassCerts); err != nil || f != DefaultFlags() {
		t.Fatalf("certificates held back: %+v, %v", f, err)
	}
	if f, err := FlagsFromEnvFor(ClassKubeconfig); err != nil || f != (Flags{Write: true, AllowPlaintext: true, SealOnRead: true}) {
		t.Fatalf("kubeconfigs: %+v, %v", f, err)
	}

	// Also after the cut-over of everything else.
	t.Setenv("SEAL_ON_READ", "false")
	t.Setenv("SEAL_ALLOW_PLAINTEXT", "false")
	if f, err := FlagsFromEnvFor(ClassCerts); err != nil || f != DefaultFlags() {
		t.Fatalf("certificates held back after the cut-over of the rest: %+v, %v", f, err)
	}
	if f, err := FlagsFromEnvFor(ClassKubeconfig); err != nil || f != (Flags{Write: true, AllowPlaintext: false}) {
		t.Fatalf("kubeconfigs: %+v, %v", f, err)
	}
	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := StoreFromEnv(newMemBlobs(), NewMemoryAccountKeys(), false, ClassKubeconfig, ClassCerts); err != nil {
		t.Fatalf("this configuration must start: %v", err)
	}

	// A class that is held back and still asks for sealing on read is a mistake.
	t.Setenv("SEAL_ON_READ_CERTS", "true")
	if _, err := FlagsFromEnvFor(ClassCerts); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

// A service reads only the switches of the classes it stores: a switch for
// another service's class must not stop it, nor switch anything on.
func TestStoreFromEnvReadsOnlyItsOwnClasses(t *testing.T) {
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE_KC", "true") // meant for Lyra and Delta
	st, err := StoreFromEnv(newMemBlobs(), nil, false, ClassCerts)
	if err != nil {
		t.Fatalf("a service that stores only certificates, without a key service: %v", err)
	}
	if st.FlagsFor(ClassCerts) != DefaultFlags() || st.FlagsFor(ClassKubeconfig) != DefaultFlags() {
		t.Fatal("a switch of another class changed this service")
	}
	// The service that does store kubeconfigs is stopped: no key service.
	if _, err := StoreFromEnv(newMemBlobs(), nil, false, ClassKubeconfig, ClassCerts); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured, got %v", err)
	}
	// A switch that cannot work for a class nobody here stores is ignored too.
	clearSealEnv(t)
	t.Setenv("SEAL_ON_READ_INFRA", "true")
	if _, err := StoreFromEnv(newMemBlobs(), nil, false, ClassKubeconfig, ClassCerts); err != nil {
		t.Fatalf("a switch of a class this service does not store: %v", err)
	}
}

// A typing mistake in a switch name would leave the class plain without
// anyone noticing. It stops the service instead.
func TestMisspelledClassSwitchIsRefused(t *testing.T) {
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE_CERT", "true")
	_, err := StoreFromEnv(newMemBlobs(), nil, false, ClassCerts)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "SEAL_WRITE_CERT") {
		t.Fatalf("want ErrInvalid naming the variable, got %v", err)
	}
}

// keysDownFor fails every call for one class, like a role that lacks the
// right to use that class's root key.
type keysDownFor struct {
	KeyService
	class Class
}

func (k keysDownFor) Wrap(ctx context.Context, class Class, plain []byte) (string, error) {
	if class == k.class {
		return "", errors.New("permission denied")
	}
	return k.KeyService.Wrap(ctx, class, plain)
}

func (k keysDownFor) Unwrap(ctx context.Context, class Class, wrapped string) ([]byte, error) {
	if class == k.class {
		return nil, errors.New("permission denied")
	}
	return k.KeyService.Unwrap(ctx, class, wrapped)
}

// A fault that concerns one class must not stop another class from being
// sealed on read.
func TestSealOnReadPauseIsPerClass(t *testing.T) {
	static, err := NewStaticKeyService(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := New(Options{Keys: keysDownFor{static, ClassKubeconfig}, Accounts: NewMemoryAccountKeys()})
	if err != nil {
		t.Fatal(err)
	}
	blobs := newMemBlobs()
	st, err := NewStore(blobs, sealer, Flags{Write: true, AllowPlaintext: true, SealOnRead: true})
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	st.OnEvent = func(e Event) { events = append(events, e) }
	blobs.put(bucket+"/"+key, kubeconfig, "")
	blobs.put(certBucket+"/"+certKey, certPEM, "")

	if got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, bucket, key); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("read of the kubeconfig: %v", err)
	}
	if IsSealedObject(blobs.raw(bucket, key)) {
		t.Fatal("the kubeconfig cannot have been sealed: its class has no key service")
	}
	if got, err := st.GetOpened(ctx, ClassCerts, acctA, certBucket, certKey); err != nil || !bytes.Equal(got, certPEM) {
		t.Fatalf("read of the certificate: %v", err)
	}
	if !IsSealedObject(blobs.raw(certBucket, certKey)) {
		t.Fatalf("the certificate was not sealed on read after another class failed; events: %+v", events)
	}
}

// A service may be told its environment only through the name of its bucket.
// The development key must be refused there too.
func TestDevKeyRefusedByBucketName(t *testing.T) {
	for _, name := range []string{"prod-certs", "staging-certs", "Production-certs"} {
		clearSealEnv(t)
		t.Setenv("R2_BUCKETNAME", name)
		t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
		if _, err := KeyServiceFromEnv(); err == nil {
			t.Fatalf("the development key was accepted with R2_BUCKETNAME=%s", name)
		}
	}
	clearSealEnv(t)
	t.Setenv("R2_BUCKETNAME", "unittest-certs")
	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := KeyServiceFromEnv(); err != nil {
		t.Fatalf("a test bucket name must not refuse the development key: %v", err)
	}
}
