package seal

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"crypto/rand"
)

// KeyService wraps and unwraps account keys with a root key that the
// service never sees. In production this is the transit engine of OpenBao
// or Vault (TransitKeyService).
type KeyService interface {
	Wrap(ctx context.Context, class Class, plaintext []byte) (wrapped string, err error)
	Unwrap(ctx context.Context, class Class, wrapped string) (plaintext []byte, err error)
}

// StaticKeyService wraps account keys with a key held in this process.
// It exists for unit tests and local development only: a key a process
// holds protects nothing in production. NewStaticKeyService refuses to
// build one when the environment says production or staging.
type StaticKeyService struct {
	key []byte
}

const staticPrefix = "static:v1:"

// NewStaticKeyService returns a key service for tests and local development.
func NewStaticKeyService(key []byte) (*StaticKeyService, error) {
	if p := protectedEnv(); p != "" {
		return nil, fmt.Errorf("%w: the static key service must not be used when %s", ErrInvalid, p)
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("%w: key must be 32 bytes", ErrInvalid)
	}
	cp := make([]byte, keySize)
	copy(cp, key)
	return &StaticKeyService{key: cp}, nil
}

func (k *StaticKeyService) Wrap(_ context.Context, class Class, plaintext []byte) (string, error) {
	gcm, err := newGCM(k.key)
	if err != nil {
		return "", err
	}
	out := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	if _, err := io.ReadFull(rand.Reader, out); err != nil {
		return "", err
	}
	out = gcm.Seal(out, out[:nonceSize], plaintext, staticAAD(class))
	return staticPrefix + base64.StdEncoding.EncodeToString(out), nil
}

func (k *StaticKeyService) Unwrap(_ context.Context, class Class, wrapped string) ([]byte, error) {
	if !strings.HasPrefix(wrapped, staticPrefix) {
		return nil, fmt.Errorf("%w: not wrapped by the static key service", ErrMalformed)
	}
	raw, err := base64.StdEncoding.DecodeString(wrapped[len(staticPrefix):])
	if err != nil || len(raw) < nonceSize+tagSize {
		return nil, ErrMalformed
	}
	gcm, err := newGCM(k.key)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], staticAAD(class))
	if err != nil {
		return nil, ErrAuth
	}
	return out, nil
}

func staticAAD(class Class) []byte {
	return joinAAD([]byte("lyrseal/static-wrap/v1"), []byte(class))
}
