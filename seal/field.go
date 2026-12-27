package seal

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Sealed field layout, a string:
//
//	lyrseal:v1:<class>:<account key version>:<base64( len(wrapped DEK) | wrapped DEK | nonce | ciphertext )>
//
// The associated data names the account, collection, document and field, so
// a value pasted into another document or field does not open.
const fieldPrefix = "lyrseal:v1:"

// IsSealedField reports whether value is a sealed field.
func IsSealedField(value string) bool { return strings.HasPrefix(value, fieldPrefix) }

// SealField seals one database field value. An empty value stays empty.
func (s *Sealer) SealField(ctx context.Context, class Class, account, coll, docID, field, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	account = CanonicalAccount(account)
	switch {
	case !validClass(class):
		return "", fmt.Errorf("%w: class %q", ErrInvalid, class)
	case !validAccount(account):
		return "", fmt.Errorf("%w: account id", ErrInvalid)
	case coll == "" || docID == "" || field == "":
		return "", fmt.Errorf("%w: collection, document id and field are required", ErrInvalid)
	case IsSealedField(plain):
		return "", ErrAlreadySealed
	}
	version, ak, err := s.activeKey(ctx, account, class)
	if err != nil {
		return "", err
	}
	defer wipe(ak)
	dek := make([]byte, keySize)
	defer wipe(dek)
	if _, err := io.ReadFull(s.rand, dek); err != nil {
		return "", fmt.Errorf("seal: random: %w", err)
	}
	aad := fieldAAD(class, version, account, coll, docID, field)
	wdek, err := s.wrapDEK(ak, dek, aad)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return "", err
	}
	payload := make([]byte, 0, 2+len(wdek)+nonceSize+len(plain)+tagSize)
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(wdek)))
	payload = append(payload, wdek...)
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		return "", fmt.Errorf("seal: random: %w", err)
	}
	payload = append(payload, nonce...)
	payload = gcm.Seal(payload, nonce, []byte(plain), aad)
	return fieldPrefix + string(class) + ":" + strconv.Itoa(version) + ":" + base64.StdEncoding.EncodeToString(payload), nil
}

// OpenField opens one database field value of the given class. A value
// sealed as another class is ErrWrongClass.
//
// An empty value is returned as it is. A value that is not sealed is returned
// unchanged with wasSealed=false while plain data is allowed; that covers
// values written before sealing, including those in an older format the
// caller opens itself.
func (s *Sealer) OpenField(ctx context.Context, want Class, account, coll, docID, field, value string) (plain string, wasSealed bool, err error) {
	if value == "" {
		return "", false, nil
	}
	if !IsSealedField(value) {
		if s.allowPlain {
			return value, false, nil
		}
		return "", false, ErrPlaintext
	}
	account = CanonicalAccount(account)
	if !validAccount(account) {
		return "", true, fmt.Errorf("%w: account id", ErrInvalid)
	}
	parts := strings.SplitN(value[len(fieldPrefix):], ":", 3)
	if len(parts) != 3 {
		return "", true, ErrMalformed
	}
	class := Class(parts[0])
	version, err := strconv.Atoi(parts[1])
	if err != nil || version < 1 || !validClass(class) {
		return "", true, ErrMalformed
	}
	if class != want {
		return "", true, ErrWrongClass
	}
	payload, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(payload) < 2 {
		return "", true, ErrMalformed
	}
	wlen := int(binary.BigEndian.Uint16(payload))
	if len(payload) < 2+wlen+nonceSize+tagSize {
		return "", true, ErrMalformed
	}
	wdek := payload[2 : 2+wlen]
	nonce := payload[2+wlen : 2+wlen+nonceSize]
	ct := payload[2+wlen+nonceSize:]

	ak, err := s.accountKey(ctx, account, class, version)
	if err != nil {
		return "", true, err
	}
	defer wipe(ak)
	aad := fieldAAD(class, version, account, coll, docID, field)
	dek, err := unwrapDEK(ak, wdek, aad)
	if err != nil {
		return "", true, err
	}
	defer wipe(dek)
	gcm, err := newGCM(dek)
	if err != nil {
		return "", true, err
	}
	out, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return "", true, ErrAuth
	}
	return string(out), true, nil
}

func fieldAAD(class Class, version int, account, coll, docID, field string) []byte {
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(version))
	return joinAAD([]byte("lyrseal/field/v1"), []byte(class), v[:], []byte(account), []byte(coll), []byte(docID), []byte(field))
}
