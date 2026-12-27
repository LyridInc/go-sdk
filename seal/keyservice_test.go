package seal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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

func TestStaticKeyServiceRefusesRealEnvironments(t *testing.T) {
	key := make([]byte, 32)
	for _, env := range [][2]string{{"ENV_CONFIG", "prod"}, {"ENV_CONFIG", "staging"}, {"R2_BUCKET_ENV", "prod"}, {"R2_BUCKET_ENV", "Staging"}} {
		t.Run(env[0]+"="+env[1], func(t *testing.T) {
			t.Setenv(env[0], env[1])
			if _, err := NewStaticKeyService(key); err == nil {
				t.Fatal("static key service was built in a real environment")
			}
		})
	}
	t.Setenv("ENV_CONFIG", "local")
	if _, err := NewStaticKeyService(key); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticKeyService(key[:16]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("16-byte key: %v", err)
	}
}

func TestStaticKeyServiceBindsClass(t *testing.T) {
	ks := staticKeys(t)
	wrapped, _ := ks.Wrap(ctx, ClassKubeconfig, []byte("0123456789abcdef0123456789abcdef"))
	if _, err := ks.Unwrap(ctx, ClassCerts, wrapped); !errors.Is(err, ErrAuth) {
		t.Fatalf("unwrap as another class: %v", err)
	}
	if got, err := ks.Unwrap(ctx, ClassKubeconfig, wrapped); err != nil || string(got) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("unwrap: %v", err)
	}
}

// fakeTransit behaves like the transit engine and the JWT login of OpenBao
// as far as this package uses them.
type fakeTransit struct {
	mu          sync.Mutex
	validTokens map[string]bool
	logins      atomic.Int64
	calls       atomic.Int64
	fail5xx     atomic.Int64 // answer this many calls with 503 first
	forbid      atomic.Bool  // answer every transit call with 403: a missing permission
	paths       []string
	srv         *httptest.Server
}

func newFakeTransit(t *testing.T) *fakeTransit {
	f := &fakeTransit{validTokens: map[string]bool{"dev-token": true}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTransit) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var in map[string]string
	json.Unmarshal(body, &in)
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	reply := func(status int, v any) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/auth/") {
		n := f.logins.Add(1)
		if in["role"] != "lyra" || in["jwt"] != "projected-token" {
			reply(400, map[string]any{"errors": []string{"bad login"}})
			return
		}
		tok := "login-token-" + string(rune('0'+n))
		f.mu.Lock()
		f.validTokens[tok] = true
		f.mu.Unlock()
		reply(200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": 900}})
		return
	}
	f.calls.Add(1)
	if f.fail5xx.Load() > 0 {
		f.fail5xx.Add(-1)
		reply(503, map[string]any{"errors": []string{"sealed"}})
		return
	}
	f.mu.Lock()
	ok := f.validTokens[r.Header.Get("X-Vault-Token")] && !f.forbid.Load()
	f.mu.Unlock()
	if !ok {
		reply(403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	switch {
	case strings.Contains(r.URL.Path, "/encrypt/"):
		reply(200, map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + in["plaintext"]}})
	case strings.Contains(r.URL.Path, "/decrypt/"):
		if !strings.HasPrefix(in["ciphertext"], "vault:v1:") {
			reply(400, map[string]any{"errors": []string{"invalid ciphertext"}})
			return
		}
		reply(200, map[string]any{"data": map[string]string{"plaintext": strings.TrimPrefix(in["ciphertext"], "vault:v1:")}})
	default:
		reply(404, map[string]any{"errors": []string{"no handler"}})
	}
}

func (f *fakeTransit) revokeAll() {
	f.mu.Lock()
	f.validTokens = map[string]bool{}
	f.mu.Unlock()
}

func TestTransitWrapUnwrap(t *testing.T) {
	f := newFakeTransit(t)
	ks, err := NewTransitKeyService(TransitConfig{Address: f.srv.URL, Env: "test", Tokens: StaticToken("dev-token"), AllowPlainHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	wrapped, err := ks.Wrap(ctx, ClassKubeconfig, key)
	if err != nil || wrapped != "vault:v1:"+base64.StdEncoding.EncodeToString(key) {
		t.Fatalf("wrap: %q %v", wrapped, err)
	}
	got, err := ks.Unwrap(ctx, ClassKubeconfig, wrapped)
	if err != nil || string(got) != string(key) {
		t.Fatalf("unwrap: %v", err)
	}
	if f.paths[0] != "/v1/transit/encrypt/lyrid-test-kc" || f.paths[1] != "/v1/transit/decrypt/lyrid-test-kc" {
		t.Fatalf("paths: %v", f.paths)
	}
	// The whole Sealer works on top of it.
	s, _ := New(Options{Keys: ks, Accounts: NewMemoryAccountKeys()})
	blob, err := s.SealObject(ctx, ClassKubeconfig, acctA, pathA, []byte("kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, _, err := s.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil || string(plain) != "kubeconfig" {
		t.Fatalf("open: %v", err)
	}
}

func TestTransitRetriesAndErrors(t *testing.T) {
	f := newFakeTransit(t)
	ks, _ := NewTransitKeyService(TransitConfig{Address: f.srv.URL, Env: "test", Tokens: StaticToken("dev-token"), AllowPlainHTTP: true})
	f.fail5xx.Store(2)
	if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err != nil {
		t.Fatalf("two 503s then success: %v", err)
	}
	f.fail5xx.Store(3)
	if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("three 503s: %v", err)
	}
	f.fail5xx.Store(0)
	before := f.calls.Load()
	if _, err := ks.Unwrap(ctx, ClassKubeconfig, "garbage"); err == nil || !strings.Contains(err.Error(), "invalid ciphertext") {
		t.Fatalf("400: %v", err)
	}
	if f.calls.Load() != before+1 {
		t.Fatal("a 400 answer was retried")
	}
	denied, _ := NewTransitKeyService(TransitConfig{Address: f.srv.URL, Env: "test", Tokens: StaticToken("wrong"), AllowPlainHTTP: true})
	_, err := denied.Unwrap(ctx, ClassKubeconfig, "vault:v1:AAAA")
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("403: %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatal("the token is in the error text")
	}
}

func TestTransitConfig(t *testing.T) {
	tok := StaticToken("x")
	for name, c := range map[string]TransitConfig{
		"plain http":   {Address: "http://bao.example", Env: "prod", Tokens: tok},
		"no address":   {Env: "prod", Tokens: tok},
		"no tokens":    {Address: "https://bao.example", Env: "prod"},
		"no env":       {Address: "https://bao.example", Tokens: tok},
		"other scheme": {Address: "ftp://bao.example", Env: "prod", Tokens: tok, AllowPlainHTTP: true},
	} {
		if _, err := NewTransitKeyService(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	ks, err := NewTransitKeyService(TransitConfig{Address: "https://bao.example/", Mount: "/seal/", Tokens: tok,
		KeyName: func(c Class) string { return "k-" + string(c) }})
	if err != nil || ks.base != "https://bao.example" || ks.mount != "seal" || ks.keyName("kc") != "k-kc" {
		t.Fatalf("config: %+v %v", ks, err)
	}
}

func TestJWTLogin(t *testing.T) {
	f := newFakeTransit(t)
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("projected-token\n"), 0o600)
	now := time.Now()
	login := &JWTLogin{Address: f.srv.URL, Mount: "jwt-test", Role: "lyra", TokenFile: file, AllowPlainHTTP: true,
		clock: func() time.Time { return now }}
	ks, _ := NewTransitKeyService(TransitConfig{Address: f.srv.URL, Env: "test", Tokens: login, AllowPlainHTTP: true})

	for i := 0; i < 5; i++ {
		if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err != nil {
			t.Fatal(err)
		}
	}
	if f.logins.Load() != 1 {
		t.Fatalf("5 calls made %d logins, want 1", f.logins.Load())
	}
	if f.paths[0] != "/v1/auth/jwt-test/login" {
		t.Fatalf("login path %q", f.paths[0])
	}
	// The key service revokes the token: the next call logs in again by itself.
	now = now.Add(time.Minute)
	f.revokeAll()
	if _, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k")); err != nil {
		t.Fatalf("after revocation: %v", err)
	}
	if f.logins.Load() != 2 {
		t.Fatalf("logins = %d, want 2", f.logins.Load())
	}
	// A login that is refused is reported, without the token.
	os.WriteFile(file, []byte("another-token"), 0o600)
	now = now.Add(time.Minute)
	f.revokeAll()
	_, err := ks.Wrap(ctx, ClassKubeconfig, []byte("k"))
	if err == nil || !strings.Contains(err.Error(), "bad login") || strings.Contains(err.Error(), "another-token") {
		t.Fatalf("refused login: %v", err)
	}
	if _, err := (&JWTLogin{Address: "http://bao.example", Role: "lyra", TokenFile: file}).Token(context.Background(), ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("plain http login: %v", err)
	}
}
