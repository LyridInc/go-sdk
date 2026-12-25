package seal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Sealed object layout:
//
//	bytes 0-7   magic "LYRSEAL1"
//	bytes 8-11  header length, big-endian uint32
//	header      JSON (objectHeader)
//	nonce       12 random bytes
//	ciphertext  AES-256-GCM output, tag included
//
// The associated data is everything before the nonce plus the storage path,
// so an object that was changed, or copied to another path, does not open.
const (
	objectMagic   = "LYRSEAL1"
	objectVersion = 1
	algA256GCM    = "A256GCM"
	maxHeaderSize = 8 << 10
)

type objectHeader struct {
	V       int    `json:"v"`
	Alg     string `json:"alg"`
	Class   Class  `json:"class"`
	Account string `json:"account"`
	AKV     int    `json:"akv"`
	WDEK    string `json:"wdek"`
	Created string `json:"created"`
}

// ObjectInfo is what a sealed object says about itself without being opened.
type ObjectInfo struct {
	Version    int
	Algorithm  string
	Class      Class
	Account    string
	KeyVersion int
	Created    string
}

// IsSealedObject reports whether b carries the sealed-object marker. A
// kubeconfig, a PEM file, a YAML or JSON document or an archive never starts
// with these eight bytes, so plain and sealed objects cannot be confused.
func IsSealedObject(b []byte) bool {
	return len(b) >= len(objectMagic) && string(b[:len(objectMagic)]) == objectMagic
}

// InspectObject reads the header of a sealed object. It needs no key.
func InspectObject(blob []byte) (ObjectInfo, error) {
	h, _, _, err := parseObject(blob)
	if err != nil {
		return ObjectInfo{}, err
	}
	return ObjectInfo{Version: h.V, Algorithm: h.Alg, Class: h.Class, Account: h.Account, KeyVersion: h.AKV, Created: h.Created}, nil
}

// SealObject seals plain for one account and one storage path. path is the
// place the result will be stored, "<bucket>/<key>"; the object opens only there.
func (s *Sealer) SealObject(ctx context.Context, class Class, account, path string, plain []byte) ([]byte, error) {
	account = CanonicalAccount(account)
	switch {
	case !validClass(class):
		return nil, fmt.Errorf("%w: class %q", ErrInvalid, class)
	case !validAccount(account):
		return nil, fmt.Errorf("%w: account id", ErrInvalid)
	case path == "":
		return nil, fmt.Errorf("%w: empty path", ErrInvalid)
	case len(plain) > MaxObjectSize:
		return nil, ErrTooLarge
	case IsSealedObject(plain):
		return nil, ErrAlreadySealed
	}
	version, ak, err := s.activeKey(ctx, account, class)
	if err != nil {
		return nil, err
	}
	defer wipe(ak)

	dek := make([]byte, keySize)
	defer wipe(dek)
	if _, err := io.ReadFull(s.rand, dek); err != nil {
		return nil, fmt.Errorf("seal: random: %w", err)
	}
	wdek, err := s.wrapDEK(ak, dek, objectDEKAAD(class, account, version))
	if err != nil {
		return nil, err
	}
	header, err := json.Marshal(objectHeader{
		V: objectVersion, Alg: algA256GCM, Class: class, Account: account, AKV: version,
		WDEK: base64.StdEncoding.EncodeToString(wdek), Created: s.now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(objectMagic)+4+len(header)+nonceSize+len(plain)+tagSize)
	out = append(out, objectMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(header)))
	out = append(out, header...)
	prefixLen := len(out)

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		return nil, fmt.Errorf("seal: random: %w", err)
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	aad := objectAAD(out[:prefixLen], path)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plain, aad), nil
}

// OpenObject opens a sealed object of the given class that was read from
// path for account. An object sealed as another class is ErrWrongClass.
//
// If blob is not sealed and plain data is allowed, it is returned unchanged
// with wasSealed=false. If plain data is not allowed, the error is ErrPlaintext.
func (s *Sealer) OpenObject(ctx context.Context, class Class, account, path string, blob []byte) (plain []byte, wasSealed bool, err error) {
	if !IsSealedObject(blob) {
		if s.allowPlain {
			return blob, false, nil
		}
		return nil, false, ErrPlaintext
	}
	account = CanonicalAccount(account)
	if !validAccount(account) {
		return nil, true, fmt.Errorf("%w: account id", ErrInvalid)
	}
	if path == "" {
		return nil, true, fmt.Errorf("%w: empty path", ErrInvalid)
	}
	h, prefix, rest, err := parseObject(blob)
	if err != nil {
		return nil, true, err
	}
	if h.Account != account {
		return nil, true, ErrWrongAccount
	}
	if h.Class != class {
		return nil, true, ErrWrongClass
	}
	wdek, err := base64.StdEncoding.DecodeString(h.WDEK)
	if err != nil {
		return nil, true, ErrMalformed
	}
	ak, err := s.accountKey(ctx, account, h.Class, h.AKV)
	if err != nil {
		return nil, true, err
	}
	defer wipe(ak)
	dek, err := unwrapDEK(ak, wdek, objectDEKAAD(h.Class, account, h.AKV))
	if err != nil {
		return nil, true, err
	}
	defer wipe(dek)
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, true, err
	}
	plain, err = gcm.Open(nil, rest[:nonceSize], rest[nonceSize:], objectAAD(prefix, path))
	if err != nil {
		return nil, true, ErrAuth
	}
	if plain == nil {
		plain = []byte{}
	}
	return plain, true, nil
}

// parseObject splits a sealed object into its header, the bytes before the
// nonce (magic, length and header), and the rest (nonce and ciphertext).
func parseObject(blob []byte) (h objectHeader, prefix, rest []byte, err error) {
	if !IsSealedObject(blob) {
		return h, nil, nil, ErrMalformed
	}
	if len(blob) < len(objectMagic)+4 {
		return h, nil, nil, ErrMalformed
	}
	hlen := binary.BigEndian.Uint32(blob[len(objectMagic):])
	if hlen == 0 || hlen > maxHeaderSize {
		return h, nil, nil, ErrMalformed
	}
	start := len(objectMagic) + 4
	end := start + int(hlen)
	if len(blob) < end+nonceSize+tagSize {
		return h, nil, nil, ErrMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(blob[start:end]))
	if err := dec.Decode(&h); err != nil {
		return h, nil, nil, ErrMalformed
	}
	if h.V != objectVersion || h.Alg != algA256GCM {
		return h, nil, nil, fmt.Errorf("%w: v=%d alg=%q", ErrUnsupported, h.V, h.Alg)
	}
	if !validClass(h.Class) || !validAccount(h.Account) || h.AKV < 1 {
		return h, nil, nil, ErrMalformed
	}
	return h, blob[:end], blob[end:], nil
}

func objectAAD(prefix []byte, path string) []byte {
	return joinAAD([]byte("lyrseal/object/v1"), prefix, []byte(path))
}

func objectDEKAAD(class Class, account string, version int) []byte {
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(version))
	return joinAAD([]byte("lyrseal/object-dek/v1"), []byte(class), []byte(account), v[:])
}
