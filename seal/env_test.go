package seal

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
)

func clearSealEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"SEAL_WRITE", "SEAL_ALLOW_PLAINTEXT", "SEAL_ON_READ",
		EnvKeyServiceAddr, EnvKeyServiceMount, EnvKeyServiceAuthMount, EnvKeyServiceRole,
		EnvKeyServiceTokenFile, EnvKeyServiceEnv, EnvKeyServicePlainHTTP, EnvDevStaticKey, EnvNoCreate,
		"ENV_CONFIG", "R2_BUCKET_ENV", "R2_BUCKETNAME", "SEAL_WRITE_CERT",
	} {
		t.Setenv(name, "")
	}
	for _, class := range Classes() {
		for _, name := range []string{"SEAL_WRITE_", "SEAL_ALLOW_PLAINTEXT_", "SEAL_ON_READ_"} {
			t.Setenv(name+classEnvName(class), "")
		}
	}
}

func TestKeyServiceFromEnvNothingSet(t *testing.T) {
	clearSealEnv(t)
	ks, err := KeyServiceFromEnv()
	if err != nil || ks != nil {
		t.Fatalf("want no key service and no error, got %v, %v", ks, err)
	}
}

// With no SEAL_* variable a service must behave as before: plain in, plain out.
func TestStoreFromEnvDefaultsChangeNothing(t *testing.T) {
	clearSealEnv(t)
	blob := newMemBlobs()
	st, err := StoreFromEnv(blob, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.HasSealer() {
		t.Fatal("no key service was configured")
	}
	ctx := context.Background()
	plain := []byte("apiVersion: v1\nkind: Config\n")
	if err := st.PutSealed(ctx, ClassKubeconfig, acctA, "b", "k", plain, "text/yaml"); err != nil {
		t.Fatal(err)
	}
	if got := blob.raw("b", "k"); string(got) != string(plain) {
		t.Fatalf("stored bytes changed: %q", got)
	}
	got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, "b", "k")
	if err != nil || string(got) != string(plain) {
		t.Fatalf("read back: %q, %v", got, err)
	}
}

func TestStoreFromEnvDevKeyRoundTrip(t *testing.T) {
	clearSealEnv(t)
	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("SEAL_WRITE", "true")
	blob := newMemBlobs()
	st, err := StoreFromEnv(blob, NewMemoryAccountKeys(), false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plain := []byte("secret")
	if err := st.PutSealed(ctx, ClassKubeconfig, acctA, "b", "k", plain, ""); err != nil {
		t.Fatal(err)
	}
	if !IsSealedObject(blob.raw("b", "k")) {
		t.Fatal("object was not sealed")
	}
	got, err := st.GetOpened(ctx, ClassKubeconfig, acctA, "b", "k")
	if err != nil || string(got) != "secret" {
		t.Fatalf("read back: %q, %v", got, err)
	}
}

func TestKeyServiceFromEnvRefusals(t *testing.T) {
	devKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"address and dev key", map[string]string{EnvKeyServiceAddr: "https://bao.example", EnvDevStaticKey: devKey}},
		{"dev key in production", map[string]string{EnvDevStaticKey: devKey, "R2_BUCKET_ENV": "prod"}},
		{"dev key in staging", map[string]string{EnvDevStaticKey: devKey, "ENV_CONFIG": "staging"}},
		{"dev key not base64", map[string]string{EnvDevStaticKey: "!!!"}},
		{"dev key wrong size", map[string]string{EnvDevStaticKey: base64.StdEncoding.EncodeToString(make([]byte, 16))}},
		{"no role", map[string]string{EnvKeyServiceAddr: "https://bao.example", EnvKeyServiceEnv: "dev"}},
		{"no environment", map[string]string{EnvKeyServiceAddr: "https://bao.example", EnvKeyServiceRole: "lyra"}},
		{"http address", map[string]string{EnvKeyServiceAddr: "http://bao.example", EnvKeyServiceRole: "lyra", EnvKeyServiceEnv: "dev"}},
		{"plain http in production", map[string]string{EnvKeyServiceAddr: "http://bao.example", EnvKeyServiceRole: "lyra", EnvKeyServicePlainHTTP: "true", "R2_BUCKET_ENV": "prod"}},
		{"bad boolean", map[string]string{EnvKeyServiceAddr: "https://bao.example", EnvKeyServiceRole: "lyra", EnvKeyServiceEnv: "dev", EnvKeyServicePlainHTTP: "maybe"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearSealEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			ks, err := KeyServiceFromEnv()
			if !errors.Is(err, ErrInvalid) || ks != nil {
				t.Fatalf("want ErrInvalid, got %v, %v", ks, err)
			}
		})
	}
}

func TestKeyServiceFromEnvTransit(t *testing.T) {
	clearSealEnv(t)
	t.Setenv(EnvKeyServiceAddr, "https://bao.example")
	t.Setenv(EnvKeyServiceRole, "lyra-prod")
	t.Setenv(EnvKeyServiceAuthMount, "jwt-cluster-a")
	t.Setenv("R2_BUCKET_ENV", "prod")
	ks, err := KeyServiceFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := ks.(*TransitKeyService)
	if !ok {
		t.Fatalf("want a transit key service, got %T", ks)
	}
	if got := tr.keyName(ClassKubeconfig); got != "lyrid-prod-kc" {
		t.Fatalf("key name %q", got)
	}
	login, ok := tr.tokens.(*JWTLogin)
	if !ok || login.TokenFile != DefaultTokenFile || login.Mount != "jwt-cluster-a" || login.Role != "lyra-prod" {
		t.Fatalf("login not built from the environment: %+v", tr.tokens)
	}
}

// A key service without somewhere to keep account keys cannot work.
func TestStoreFromEnvNeedsAccountKeys(t *testing.T) {
	clearSealEnv(t)
	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := StoreFromEnv(newMemBlobs(), nil, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

// Sealing switched on with no key service must stop the service at start-up.
func TestStoreFromEnvWriteWithoutKeyService(t *testing.T) {
	clearSealEnv(t)
	t.Setenv("SEAL_WRITE", "true")
	if _, err := StoreFromEnv(newMemBlobs(), nil, false); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured, got %v", err)
	}
}

func TestStoreCheck(t *testing.T) {
	clearSealEnv(t)
	ctx := context.Background()
	plainOnly, err := StoreFromEnv(newMemBlobs(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := plainOnly.Check(ctx, ClassKubeconfig); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured, got %v", err)
	}
	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	st, err := StoreFromEnv(newMemBlobs(), NewMemoryAccountKeys(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Check(ctx, ClassKubeconfig); err != nil {
		t.Fatal(err)
	}
	if err := st.Check(ctx, Class("Not A Class")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

// SEAL_NO_CREATE=true: the service seals only for accounts that have a key.
func TestStoreFromEnvNoCreate(t *testing.T) {
	clearSealEnv(t)
	t.Setenv(EnvDevStaticKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("SEAL_WRITE", "true")
	accounts := NewMemoryAccountKeys()
	creator, err := StoreFromEnv(newMemBlobs(), accounts, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvNoCreate, "true")
	st, err := StoreFromEnv(newMemBlobs(), accounts, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.PutSealed(ctx, ClassKubeconfig, acctA, "b", "k", []byte("x"), ""); !errors.Is(err, ErrNoAccountKey) {
		t.Fatalf("want ErrNoAccountKey, got %v", err)
	}
	if err := creator.EnsureAccountKey(ctx, ClassKubeconfig, acctA); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSealed(ctx, ClassKubeconfig, acctA, "b", "k", []byte("x"), ""); err != nil {
		t.Fatalf("with a prepared key: %v", err)
	}
	t.Setenv(EnvNoCreate, "sometimes")
	if _, err := StoreFromEnv(newMemBlobs(), accounts, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad value: %v", err)
	}
}
