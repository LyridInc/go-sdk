package seal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This test runs against a real OpenBao (or Vault). It is skipped unless
// both variables are set, and it needs a token that may configure the
// server, so point it at a throwaway dev server only:
//
//	docker run -d --rm -p 127.0.0.1:18210:8200 -e BAO_DEV_ROOT_TOKEN_ID=<token> \
//	  quay.io/openbao/openbao:2.7.4 server -dev -dev-listen-address=0.0.0.0:8200
//	SEAL_TEST_BAO_ADDR=http://127.0.0.1:18210 SEAL_TEST_BAO_TOKEN=<token> go test -run Integration ./seal/
func TestIntegrationOpenBao(t *testing.T) {
	addr, root := os.Getenv("SEAL_TEST_BAO_ADDR"), os.Getenv("SEAL_TEST_BAO_TOKEN")
	if addr == "" || root == "" {
		t.Skip("SEAL_TEST_BAO_ADDR and SEAL_TEST_BAO_TOKEN are not set")
	}
	api := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, addr+"/v1/"+path, rd)
		req.Header.Set("X-Vault-Token", root)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	must := func(method, path string, body any) map[string]any {
		t.Helper()
		status, out := api(method, path, body)
		if status >= 300 {
			t.Fatalf("%s %s: %d %v", method, path, status, out["errors"])
		}
		return out
	}

	// A fresh set of names for each run, so the test can be repeated.
	run := fmt.Sprintf("it%d", time.Now().UnixNano()%1e9)
	mount, authMount, env := "transit-"+run, "jwt-"+run, run
	keyName := "lyrid-" + env + "-kc"

	// Transit engine and the root key for kubeconfigs, as the design sets it.
	must("POST", "sys/mounts/"+mount, map[string]any{"type": "transit"})
	must("POST", mount+"/keys/"+keyName, map[string]any{"type": "aes256-gcm96", "exportable": false, "allow_plaintext_backup": false})

	// Policies: Lyra may wrap and unwrap, Delta may only unwrap, a Vega in a
	// customer cluster may do neither.
	policy := func(name string, caps ...string) {
		var rules []string
		for _, c := range caps {
			rules = append(rules, fmt.Sprintf("path \"%s/%s/%s\" { capabilities = [\"update\"] }", mount, c, keyName))
		}
		if len(rules) == 0 {
			rules = []string{fmt.Sprintf("path \"%s/*\" { capabilities = [\"deny\"] }", mount)}
		}
		must("PUT", "sys/policies/acl/"+name, map[string]any{"policy": strings.Join(rules, "\n")})
	}
	policy(run+"-lyra", "encrypt", "decrypt")
	policy(run+"-delta", "decrypt")
	policy(run + "-customer-vega")

	// JWT login with the public key of a "cluster" we make up here.
	clusterKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&clusterKey.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	must("POST", "sys/auth/"+authMount, map[string]any{"type": "jwt"})
	must("POST", "auth/"+authMount+"/config", map[string]any{"jwt_validation_pubkeys": []string{pubPEM}})
	dir := t.TempDir()
	identity := func(name string) *JWTLogin {
		subject := "system:serviceaccount:lyrid:" + name
		must("POST", "auth/"+authMount+"/role/"+name, map[string]any{
			"role_type": "jwt", "bound_audiences": []string{"openbao"}, "user_claim": "sub",
			"bound_subject": subject, "token_policies": []string{run + "-" + name}, "token_ttl": "15m",
		})
		file := filepath.Join(dir, name)
		os.WriteFile(file, []byte(signES256(t, clusterKey, map[string]any{
			"iss": "https://kubernetes.default.svc", "sub": subject, "aud": []string{"openbao"},
			"exp": time.Now().Add(10 * time.Minute).Unix(), "iat": time.Now().Unix(),
		})), 0o600)
		return &JWTLogin{Address: addr, Mount: authMount, Role: name, TokenFile: file, AllowPlainHTTP: true}
	}
	sealerFor := func(login *JWTLogin, accounts AccountKeys, noCreate bool) *Sealer {
		ks, err := NewTransitKeyService(TransitConfig{Address: addr, Mount: mount, Env: env, Tokens: login, AllowPlainHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(Options{Keys: ks, Accounts: accounts, NoCreate: noCreate})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	accounts := NewMemoryAccountKeys()
	lyra := sealerFor(identity("lyra"), accounts, false)
	delta := sealerFor(identity("delta"), accounts, false)
	customerVega := sealerFor(identity("customer-vega"), accounts, true)

	// Lyra seals and opens.
	blob, err := lyra.SealObject(ctx, ClassKubeconfig, acctA, pathA, kubeconfig)
	if err != nil {
		t.Fatalf("lyra seal: %v", err)
	}
	if got, _, err := lyra.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("lyra open: %v", err)
	}
	_, wrapped, _ := accounts.Active(ctx, acctA, ClassKubeconfig)
	if !strings.HasPrefix(wrapped, "vault:v1:") {
		t.Fatalf("wrapped account key has an unexpected form (prefix %q)", wrapped[:9])
	}

	// Delta opens what Lyra sealed, and cannot create a key for a new account.
	if got, _, err := delta.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil || !bytes.Equal(got, kubeconfig) {
		t.Fatalf("delta open: %v", err)
	}
	if _, err := delta.SealObject(ctx, ClassKubeconfig, acctB, "p", []byte("x")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("delta created an account key: %v", err)
	}
	// Once Lyra has prepared the account, Delta seals for it with the right
	// to unwrap alone, and Lyra opens what Delta sealed.
	if err := lyra.EnsureAccountKey(ctx, ClassKubeconfig, acctB); err != nil {
		t.Fatalf("lyra prepares the account: %v", err)
	}
	fromDelta, err := delta.SealObject(ctx, ClassKubeconfig, acctB, "p", []byte("written by delta"))
	if err != nil {
		t.Fatalf("delta seals for a prepared account: %v", err)
	}
	if got, _, err := lyra.OpenObject(ctx, ClassKubeconfig, acctB, "p", fromDelta); err != nil || string(got) != "written by delta" {
		t.Fatalf("lyra opens what delta sealed: %v", err)
	}
	// Rotating an account key: old and new objects both open.
	if v, err := lyra.RotateAccountKey(ctx, ClassKubeconfig, acctB); err != nil || v != 2 {
		t.Fatalf("rotate account key: %d %v", v, err)
	}
	if got, _, err := delta.OpenObject(ctx, ClassKubeconfig, acctB, "p", fromDelta); err != nil || string(got) != "written by delta" {
		t.Fatalf("open after account key rotation: %v", err)
	}

	// A Vega in a customer cluster holds the same wrapped key and the sealed
	// object, and still opens nothing.
	if _, _, err := customerVega.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("customer-side vega opened a kubeconfig: %v", err)
	}

	// Rotating the root key: what was wrapped before still opens, and after
	// a rewrap the stored value names the new version and opens too.
	must("POST", mount+"/keys/"+keyName+"/rotate", nil)
	lyra.Forget(acctA)
	if _, _, err := lyra.OpenObject(ctx, ClassKubeconfig, acctA, pathA, blob); err != nil {
		t.Fatalf("open after root key rotation: %v", err)
	}
	re := must("POST", mount+"/rewrap/"+keyName, map[string]any{"ciphertext": wrapped})
	rewrapped, _ := re["data"].(map[string]any)["ciphertext"].(string)
	if !strings.HasPrefix(rewrapped, "vault:v2:") {
		t.Fatalf("rewrap gave %q", rewrapped[:9])
	}
	ks, _ := NewTransitKeyService(TransitConfig{Address: addr, Mount: mount, Env: env, Tokens: StaticToken(root), AllowPlainHTTP: true})
	a, err1 := ks.Unwrap(ctx, ClassKubeconfig, wrapped)
	b, err2 := ks.Unwrap(ctx, ClassKubeconfig, rewrapped)
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) || len(a) <= 32 {
		t.Fatalf("rewrapped key differs: %v %v", err1, err2)
	}

	// The root key cannot be exported.
	if status, _ := api("GET", mount+"/export/encryption-key/"+keyName, nil); status == 200 {
		t.Fatal("the root key can be exported")
	}
}

// signES256 makes a JWT the way a cluster signs a service-account token.
func signES256(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]string{"alg": "ES256", "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}
