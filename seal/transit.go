package seal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// TransitConfig configures a TransitKeyService.
type TransitConfig struct {
	// Address of OpenBao or Vault, for example "https://bao.example.com".
	// It must be https, unless AllowPlainHTTP is set for local development.
	Address string
	// Mount is the path of the transit engine. Default "transit".
	Mount string
	// Env names the environment in the default key name, "lyrid-<env>-<class>".
	Env string
	// KeyName overrides the default key name for a class.
	KeyName func(Class) string
	// Tokens supplies the login token. Required.
	Tokens TokenSource
	// HTTPClient is optional. The default client keeps Go's TLS defaults,
	// which include the hybrid post-quantum key exchange. Do not set curve
	// preferences on a client passed here.
	HTTPClient *http.Client
	// AllowPlainHTTP permits an http:// address. Local development only.
	AllowPlainHTTP bool
}

// TransitKeyService is the production KeyService: the transit engine of
// OpenBao or Vault. The root key stays inside it. A service is allowed to
// wrap or unwrap a class only if its policy says so, and every call is in
// the key service's audit log.
type TransitKeyService struct {
	base    string
	mount   string
	keyName func(Class) string
	tokens  TokenSource
	http    *http.Client
}

// TokenSource supplies the token sent to the key service.
//
// refused is a token the key service has just turned down with 403, or ""
// for none. A source that can log in again does so only if refused is still
// the token it holds: when many callers are turned down at once, one login
// follows, not one each.
type TokenSource interface {
	Token(ctx context.Context, refused string) (string, error)
}

// StaticToken is a fixed token. For local development and tests.
type StaticToken string

func (t StaticToken) Token(context.Context, string) (string, error) { return string(t), nil }

// defaultHTTPTimeout bounds one call to the key service. The calls are tiny.
const defaultHTTPTimeout = 5 * time.Second

// noRedirects returns a client that does not follow redirects. A redirect
// would carry the token, the login JWT and the plain account key to
// wherever it points, to another host or to plain http.
func noRedirects(hc *http.Client) *http.Client {
	if hc == nil {
		hc = &http.Client{Timeout: defaultHTTPTimeout}
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// NewTransitKeyService returns a KeyService backed by a transit engine.
func NewTransitKeyService(c TransitConfig) (*TransitKeyService, error) {
	base, err := checkAddress(c.Address, c.AllowPlainHTTP)
	if err != nil {
		return nil, err
	}
	if c.Tokens == nil {
		return nil, fmt.Errorf("%w: Tokens is required", ErrInvalid)
	}
	mount := strings.Trim(c.Mount, "/")
	if mount == "" {
		mount = "transit"
	}
	keyName := c.KeyName
	if keyName == nil {
		env := strings.TrimSpace(c.Env)
		if env == "" {
			return nil, fmt.Errorf("%w: Env or KeyName is required", ErrInvalid)
		}
		keyName = func(class Class) string { return "lyrid-" + env + "-" + string(class) }
	}
	return &TransitKeyService{base: base, mount: mount, keyName: keyName, tokens: c.Tokens, http: noRedirects(c.HTTPClient)}, nil
}

func checkAddress(addr string, allowPlain bool) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(addr), "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: key service address", ErrInvalid)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && allowPlain) {
		return "", fmt.Errorf("%w: key service address must be https", ErrInvalid)
	}
	return u.String(), nil
}

func (t *TransitKeyService) Wrap(ctx context.Context, class Class, plaintext []byte) (string, error) {
	if !validClass(class) {
		return "", fmt.Errorf("%w: class %q", ErrInvalid, class)
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	body := map[string]string{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}
	if err := t.call(ctx, "encrypt", class, body, &out); err != nil {
		return "", err
	}
	if out.Data.Ciphertext == "" {
		return "", errors.New("seal: key service returned no ciphertext")
	}
	return out.Data.Ciphertext, nil
}

func (t *TransitKeyService) Unwrap(ctx context.Context, class Class, wrapped string) ([]byte, error) {
	if !validClass(class) {
		return nil, fmt.Errorf("%w: class %q", ErrInvalid, class)
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := t.call(ctx, "decrypt", class, map[string]string{"ciphertext": wrapped}, &out); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
	if err != nil || len(key) == 0 {
		return nil, errors.New("seal: key service returned no plaintext")
	}
	return key, nil
}

// call posts to <mount>/<op>/<key name>. It asks for a fresh token once when
// the key service answers 403, and tries again on a network error or a 5xx.
// A second 403, or a 403 for a token the source will not replace, is a
// missing permission: it is returned, with no further login.
func (t *TransitKeyService) call(ctx context.Context, op string, class Class, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	endpoint := t.base + "/v1/" + t.mount + "/" + op + "/" + url.PathEscape(t.keyName(class))
	var refused, turnedDown string
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 300 * time.Millisecond):
			}
		}
		token, err := t.tokens.Token(ctx, refused)
		refused = ""
		if err != nil {
			return fmt.Errorf("seal: key service login: %w", err)
		}
		if turnedDown != "" && token == turnedDown {
			return lastErr // the same token would be turned down again
		}
		status, respBody, err := postJSON(ctx, t.http, endpoint, token, payload)
		switch {
		case err != nil:
			lastErr = fmt.Errorf("seal: key service %s: %w", op, err)
			continue
		case status == http.StatusOK:
			if err := json.Unmarshal(respBody, out); err != nil {
				return fmt.Errorf("seal: key service %s: unreadable answer", op)
			}
			return nil
		case status == http.StatusForbidden:
			lastErr = fmt.Errorf("seal: key service %s: 403 %s", op, apiErrors(respBody))
			if turnedDown != "" {
				return lastErr // a fresh token was turned down too
			}
			// The token may have expired or been revoked: log in again, once.
			turnedDown, refused = token, token
			continue
		case status >= 500:
			lastErr = fmt.Errorf("seal: key service %s: %d %s", op, status, apiErrors(respBody))
			continue
		default:
			return fmt.Errorf("seal: key service %s: %d %s", op, status, apiErrors(respBody))
		}
	}
	return lastErr
}

func postJSON(ctx context.Context, hc *http.Client, endpoint, token string, payload []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// A *url.Error carries the URL but never the body or the token.
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

// apiErrors returns the error text of a key service answer. The key service
// does not put secrets in it.
func apiErrors(body []byte) string {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &e) == nil && len(e.Errors) > 0 {
		s := strings.Join(e.Errors, "; ")
		if len(s) > 300 {
			s = s[:300]
		}
		return s
	}
	return ""
}

// JWTLogin logs in to the key service with a service-account token that
// Kubernetes puts in the pod (a projected volume with the audience the key
// service expects). The login token it gets back is short-lived; JWTLogin
// keeps it until shortly before it ends and then logs in again, reading the
// file anew because Kubernetes replaces it.
type JWTLogin struct {
	// Address of the key service. Must be https unless AllowPlainHTTP is set.
	Address string
	// Mount of the JWT auth method, for example "jwt-<cluster>". Default "jwt".
	Mount string
	// Role to log in as.
	Role string
	// TokenFile is the path of the projected service-account token.
	TokenFile      string
	HTTPClient     *http.Client
	AllowPlainHTTP bool

	once     sync.Once
	sem      chan struct{} // a lock that a waiting caller can give up on
	token    string
	obtained time.Time
	expires  time.Time
	failed   error // the last login failure, remembered for a moment
	failedAt time.Time
	clock    func() time.Time // for tests
}

const (
	// A token this fresh that is turned down is not an expired token but a
	// missing permission: logging in again would change nothing.
	minReloginInterval = 10 * time.Second
	// After a failed login, callers get the same error for this long
	// instead of queueing behind one attempt after another.
	loginFailurePause = 5 * time.Second
)

func (j *JWTLogin) Token(ctx context.Context, refused string) (string, error) {
	j.once.Do(func() { j.sem = make(chan struct{}, 1) })
	select {
	case j.sem <- struct{}{}:
		defer func() { <-j.sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	now := time.Now()
	if j.clock != nil {
		now = j.clock()
	}
	if j.token != "" && now.Before(j.expires) {
		switch {
		case refused == "", refused != j.token:
			return j.token, nil // still good, or already replaced by another caller
		case now.Sub(j.obtained) < minReloginInterval:
			return j.token, nil // fresh and turned down: a permission, not an old token
		}
	}
	if j.failed != nil && now.Sub(j.failedAt) < loginFailurePause {
		return "", j.failed
	}
	token, life, err := j.login(ctx)
	if err != nil {
		if ctx.Err() == nil { // not this caller giving up: the next ones would fail the same way
			j.failed, j.failedAt = err, now
		}
		return "", err
	}
	// Renew at four fifths of the life, so a token is never used in its last moments.
	j.failed = nil
	j.token, j.obtained, j.expires = token, now, now.Add(life*4/5)
	return j.token, nil
}

func (j *JWTLogin) login(ctx context.Context) (string, time.Duration, error) {
	base, err := checkAddress(j.Address, j.AllowPlainHTTP)
	if err != nil {
		return "", 0, err
	}
	if j.Role == "" || j.TokenFile == "" {
		return "", 0, fmt.Errorf("%w: Role and TokenFile are required", ErrInvalid)
	}
	jwt, err := os.ReadFile(j.TokenFile)
	if err != nil {
		return "", 0, fmt.Errorf("read service-account token: %w", err)
	}
	mount := strings.Trim(j.Mount, "/")
	if mount == "" {
		mount = "jwt"
	}
	payload, err := json.Marshal(map[string]string{"role": j.Role, "jwt": strings.TrimSpace(string(jwt))})
	if err != nil {
		return "", 0, err
	}
	status, body, err := postJSON(ctx, noRedirects(j.HTTPClient), base+"/v1/auth/"+mount+"/login", "", payload)
	if err != nil {
		return "", 0, err
	}
	if status != http.StatusOK {
		return "", 0, fmt.Errorf("login as %q: %d %s", j.Role, status, apiErrors(body))
	}
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Auth.ClientToken == "" {
		return "", 0, errors.New("login: no token in the answer")
	}
	life := time.Duration(out.Auth.LeaseDuration) * time.Second
	if life <= 0 {
		life = time.Minute
	}
	return out.Auth.ClientToken, life, nil
}
