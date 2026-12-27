package seal

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestFieldRoundTrip(t *testing.T) {
	f := newFixture(t, Options{})
	for _, plain := range []string{"p", "postgres://user:pw@host/db", strings.Repeat("long ", 5000), "üñí—☃"} {
		sealed, err := f.s.SealField(ctx, ClassFields, acctA, "env", "doc1", "value", plain)
		if err != nil {
			t.Fatal(err)
		}
		if !IsSealedField(sealed) || !strings.HasPrefix(sealed, "lyrseal:v1:fields:1:") {
			t.Fatalf("unexpected sealed form %q", sealed[:40])
		}
		if len(plain) > 8 && strings.Contains(sealed, plain) {
			t.Fatal("plain value visible in sealed field")
		}
		got, wasSealed, err := f.s.OpenField(ctx, ClassFields, acctA, "env", "doc1", "value", sealed)
		if err != nil || !wasSealed || got != plain {
			t.Fatalf("open: sealed=%v err=%v", wasSealed, err)
		}
	}
}

func TestFieldBoundToItsPlace(t *testing.T) {
	f := newFixture(t, Options{})
	sealed, _ := f.s.SealField(ctx, ClassFields, acctA, "env", "doc1", "value", "secret")
	f.s.SealField(ctx, ClassFields, acctB, "env", "doc1", "value", "other") // B has a key too
	for name, args := range map[string][4]string{
		"other collection": {acctA, "cluster_env", "doc1", "value"},
		"other document":   {acctA, "env", "doc2", "value"},
		"other field":      {acctA, "env", "doc1", "password"},
		"other account":    {acctB, "env", "doc1", "value"},
	} {
		if _, _, err := f.s.OpenField(ctx, ClassFields, args[0], args[1], args[2], args[3], sealed); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: err = %v, want ErrAuth", name, err)
		}
	}
}

func TestFieldTampering(t *testing.T) {
	f := newFixture(t, Options{})
	sealed, _ := f.s.SealField(ctx, ClassFields, acctA, "env", "doc1", "value", "secret")
	head := sealed[:strings.LastIndex(sealed, ":")+1]
	payload, _ := base64.StdEncoding.DecodeString(sealed[len(head):])
	for i := range payload {
		mod := append([]byte{}, payload...)
		mod[i] ^= 0x01
		if _, _, err := f.s.OpenField(ctx, ClassFields, acctA, "env", "doc1", "value", head+base64.StdEncoding.EncodeToString(mod)); err == nil {
			t.Fatalf("flip of payload byte %d was not detected", i)
		}
	}
	for n := 0; n < len(payload); n += 7 {
		if _, _, err := f.s.OpenField(ctx, ClassFields, acctA, "env", "doc1", "value", head+base64.StdEncoding.EncodeToString(payload[:n])); err == nil {
			t.Fatalf("payload cut to %d bytes opened", n)
		}
	}
	for _, bad := range []string{"lyrseal:v1:", "lyrseal:v1:fields", "lyrseal:v1:fields:x:AAAA", "lyrseal:v1:fields:0:AAAA", "lyrseal:v1:FIELDS:1:AAAA", "lyrseal:v1:fields:1:!!!"} {
		if _, _, err := f.s.OpenField(ctx, ClassFields, acctA, "env", "doc1", "value", bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: err = %v, want ErrMalformed", bad, err)
		}
	}
	// A value sealed for class "fields" does not open as another class.
	other := strings.Replace(sealed, ":fields:", ":kc:", 1)
	if _, _, err := f.s.OpenField(ctx, ClassFields, acctA, "env", "doc1", "value", other); err == nil {
		t.Fatal("class swap in a sealed field was not detected")
	}
}

func TestFieldPlainAndEmpty(t *testing.T) {
	allow := newFixture(t, Options{AllowPlaintext: true})
	if got, wasSealed, err := allow.s.OpenField(ctx, ClassFields, acctA, "env", "d", "f", "old plain value"); err != nil || wasSealed || got != "old plain value" {
		t.Fatalf("plain allowed: %q %v %v", got, wasSealed, err)
	}
	deny := newFixture(t, Options{})
	if _, _, err := deny.s.OpenField(ctx, ClassFields, acctA, "env", "d", "f", "old plain value"); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("plain refused: %v", err)
	}
	// Empty stays empty in both directions, whatever the switch.
	if got, err := deny.s.SealField(ctx, ClassFields, acctA, "env", "d", "f", ""); err != nil || got != "" {
		t.Fatalf("seal empty: %q %v", got, err)
	}
	if got, wasSealed, err := deny.s.OpenField(ctx, ClassFields, acctA, "env", "d", "f", ""); err != nil || wasSealed || got != "" {
		t.Fatalf("open empty: %q %v %v", got, wasSealed, err)
	}
	sealed, _ := deny.s.SealField(ctx, ClassFields, acctA, "env", "d", "f", "x")
	if _, err := deny.s.SealField(ctx, ClassFields, acctA, "env", "d", "f", sealed); !errors.Is(err, ErrAlreadySealed) {
		t.Fatalf("sealing a sealed field: %v", err)
	}
	if _, err := deny.s.SealField(ctx, ClassFields, acctA, "", "d", "f", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing collection: %v", err)
	}
}
