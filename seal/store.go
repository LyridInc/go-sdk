package seal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// BlobStore is the little a Store needs from object storage. Each service
// adapts its own S3 client to it in a few lines.
type BlobStore interface {
	// GetBlob returns an object and a tag that identifies exactly this
	// content (the ETag). The tag may be empty if the storage has none.
	GetBlob(ctx context.Context, bucket, key string) (data []byte, etag string, err error)
	// PutBlob writes an object.
	PutBlob(ctx context.Context, bucket, key string, data []byte, contentType string) error
}

// ConditionalBlobStore is a BlobStore that can also write on the condition
// that the object did not change since it was read (S3 "If-Match"). A Store
// needs it to seal an object in place safely: without it, sealing an old
// copy could overwrite a newer one written in between.
type ConditionalBlobStore interface {
	BlobStore
	// PutBlobIfMatch writes only if the object still has this tag, and
	// returns ErrChanged if it does not.
	PutBlobIfMatch(ctx context.Context, bucket, key string, data []byte, contentType, etag string) error
}

// ErrChanged: the object was changed by someone else after it was read.
var ErrChanged = errors.New("seal: object changed since it was read")

// ErrNoConditionalWrite: an object can only be sealed in place on storage
// that can write on the condition that the object did not change.
var ErrNoConditionalWrite = errors.New("seal: storage cannot write conditionally")

// ErrWriteOff: sealing in place was asked for while Write is off.
var ErrWriteOff = errors.New("seal: SEAL_WRITE is off")

// Flags are the switches of a Store. The zero value is not the default: use
// DefaultFlags or FlagsFromEnv.
type Flags struct {
	// Write seals every object PutSealed writes. Off, PutSealed writes plain
	// objects, as the services did before.
	Write bool
	// AllowPlaintext lets GetOpened return objects that are not sealed. It
	// stays on until every object has been sealed.
	AllowPlaintext bool
	// SealOnRead makes GetOpened seal a plain object in place after reading
	// it. It needs Write, and storage that supports conditional writes.
	//
	// It is a switch of its own, off by default, because it changes objects
	// that are in use: every service that reads them must already be able to
	// open sealed objects.
	SealOnRead bool
}

// DefaultFlags changes nothing: plain objects are read and written as before.
func DefaultFlags() Flags { return Flags{Write: false, AllowPlaintext: true, SealOnRead: false} }

// FlagsFromEnv reads the switches from the environment:
//
//	SEAL_WRITE            seal what is written            (default false)
//	SEAL_ALLOW_PLAINTEXT  still accept plain objects      (default true)
//	SEAL_ON_READ          seal a plain object when read   (default false; needs SEAL_WRITE)
//
// With nothing set, a service behaves exactly as it did before this package.
//
// These apply to every class. FlagsFromEnvFor reads the switches of one.
func FlagsFromEnv() (Flags, error) {
	return flagsFromEnv("", DefaultFlags())
}

// FlagsFromEnvFor reads the switches of one class. Each switch can be set
// for that class alone by adding the class in upper case to its name:
//
//	SEAL_WRITE_CERTS  SEAL_ALLOW_PLAINTEXT_CERTS  SEAL_ON_READ_CERTS
//	SEAL_WRITE_KC     SEAL_ALLOW_PLAINTEXT_KC     SEAL_ON_READ_KC
//
// A switch that is not set for the class takes the value of the general
// one. This is how one kind of data is sealed before another: the readers
// of certificates and of kubeconfigs are not the same services, and a class
// may only be switched on when all of its readers can open sealed objects.
//
// A class that is held back with SEAL_WRITE_<CLASS>=false does not take
// over the two general switches that only make sense while sealing is on:
// for it, plain objects stay accepted and nothing is sealed on read, unless
// its own switches say otherwise.
func FlagsFromEnvFor(class Class) (Flags, error) {
	general, err := FlagsFromEnv()
	if err != nil {
		return general, err
	}
	if !validClass(class) {
		return general, fmt.Errorf("%w: class", ErrInvalid)
	}
	return flagsFromEnv("_"+classEnvName(class), general)
}

// classEnvName is the class as it appears in a variable name: "CERTS".
func classEnvName(class Class) string {
	return strings.ToUpper(strings.ReplaceAll(string(class), "-", "_"))
}

func flagsFromEnv(suffix string, def Flags) (Flags, error) {
	f := def
	var err error
	if f.Write, err = envBool("SEAL_WRITE"+suffix, def.Write); err != nil {
		return f, err
	}
	if suffix != "" && !f.Write {
		def.AllowPlaintext, def.SealOnRead = true, false
	}
	if f.AllowPlaintext, err = envBool("SEAL_ALLOW_PLAINTEXT"+suffix, def.AllowPlaintext); err != nil {
		return f, err
	}
	if f.SealOnRead, err = envBool("SEAL_ON_READ"+suffix, def.SealOnRead); err != nil {
		return f, err
	}
	if err := f.Validate(); err != nil {
		if suffix != "" {
			return f, fmt.Errorf("%w (switches ending in %s)", err, suffix)
		}
		return f, err
	}
	return f, nil
}

// Validate refuses combinations that cannot work.
func (f Flags) Validate() error {
	if !f.Write && !f.AllowPlaintext {
		return fmt.Errorf("%w: SEAL_WRITE=false with SEAL_ALLOW_PLAINTEXT=false would write plain objects and then refuse to read them", ErrInvalid)
	}
	if f.SealOnRead && !f.Write {
		return fmt.Errorf("%w: SEAL_ON_READ needs SEAL_WRITE", ErrInvalid)
	}
	return nil
}

func envBool(name string, def bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return def, fmt.Errorf("%w: %s must be true or false", ErrInvalid, name)
}

// EventKind says what a Store did that an operator may want to count.
type EventKind string

const (
	EventPlainRead         EventKind = "plain-read"           // a plain object was read and returned
	EventPlainWrite        EventKind = "plain-write"          // a plain object was written (Write is off)
	EventSealedOnRead      EventKind = "sealed-on-read"       // a plain object was sealed in place after a read
	EventSealOnReadSkipped EventKind = "seal-on-read-skipped" // it could not be sealed safely (see Err)
	EventSealOnReadFailed  EventKind = "seal-on-read-failed"  // sealing it failed (see Err); the read still succeeded
)

// Event is reported to Store.OnEvent. It never carries object contents.
type Event struct {
	Kind   EventKind
	Bucket string
	Key    string
	Err    error
}

// Store reads and writes objects through a Sealer. It is the one way a
// service should touch a bucket that holds customer secrets.
type Store struct {
	blob       BlobStore
	sealer     *Sealer
	flags      Flags
	classFlags map[Class]Flags // classes whose switches differ from flags
	// OnEvent, if set, is called for the events above. Use it for logs and
	// counters. It must not block.
	OnEvent func(Event)
	// Legacy, if set, is for a bucket whose objects were stored in an older
	// encryption before this package. It is given an object that is not
	// sealed and returns its plain content. GetOpened returns that content,
	// and sealing on read and SealInPlace seal it, so the older encryption
	// is replaced, not wrapped. An error from it fails the call.
	//
	// It does not change what PutSealed writes while Write is off: a service
	// that must keep writing the older encryption until then does that
	// itself. Copy refuses such an object.
	Legacy func(ctx context.Context, class Class, account, bucket, key string, stored []byte) ([]byte, error)
	// AccountOf, if set, names the account that owns bucket/key, for buckets
	// whose keys say so (for example a key that starts with the account id).
	// Every call is then refused with ErrWrongAccount unless the account it
	// passes is that one. Without it, a caller that passes the wrong account
	// for a plain object would seal it for that wrong account.
	AccountOf func(bucket, key string) string
	// SealOnReadTimeout bounds the sealing that follows the read of a plain
	// object. Zero means DefaultSealOnReadTimeout.
	SealOnReadTimeout time.Duration

	// pauses: class -> unix nanoseconds until which sealing on read rests
	// for that class. One class's fault must not hold up another's.
	pauses sync.Map
}

const (
	// DefaultSealOnReadTimeout: a read of a plain object waits at most this
	// long for the sealing that follows it.
	DefaultSealOnReadTimeout = 5 * time.Second
	// sealOnReadPause: after sealing on read failed (the key service is
	// down, say), reads of that class do not try again for this long.
	sealOnReadPause = time.Minute
)

// checkAccount applies AccountOf.
func (st *Store) checkAccount(account, bucket, key string) error {
	if st.AccountOf == nil {
		return nil
	}
	if owner := CanonicalAccount(st.AccountOf(bucket, key)); owner == "" || owner != CanonicalAccount(account) {
		return ErrWrongAccount
	}
	return nil
}

// EnsureAccountKey makes sure the account has a key for the class. See
// Sealer.EnsureAccountKey.
func (st *Store) EnsureAccountKey(ctx context.Context, class Class, account string) error {
	if st.sealer == nil {
		return ErrNotConfigured
	}
	return st.sealer.EnsureAccountKey(ctx, class, account)
}

// NewStore returns a Store. sealer may be nil while Write is off: plain
// objects are then read and written as before, and meeting a sealed object
// is ErrNotConfigured. That lets a service ship the new code path before
// the key service exists.
func NewStore(blob BlobStore, sealer *Sealer, flags Flags) (*Store, error) {
	if blob == nil {
		return nil, fmt.Errorf("%w: blob store is required", ErrInvalid)
	}
	if err := flags.Validate(); err != nil {
		return nil, err
	}
	if flags.Write && sealer == nil {
		return nil, fmt.Errorf("%w: SEAL_WRITE is on", ErrNotConfigured)
	}
	return &Store{blob: blob, sealer: sealer, flags: flags}, nil
}

// Flags returns the general switches of this Store. A class may have its
// own: see FlagsFor.
func (st *Store) Flags() Flags { return st.flags }

// FlagsFor returns the switches that apply to a class.
func (st *Store) FlagsFor(class Class) Flags {
	if f, ok := st.classFlags[class]; ok {
		return f
	}
	return st.flags
}

// SetClassFlags gives one class switches of its own. Call it while the
// Store is being set up: it must not run while the Store is in use.
func (st *Store) SetClassFlags(class Class, flags Flags) error {
	if !validClass(class) {
		return fmt.Errorf("%w: class", ErrInvalid)
	}
	if err := flags.Validate(); err != nil {
		return err
	}
	if flags.Write && st.sealer == nil {
		return fmt.Errorf("%w: sealing is on for class %s", ErrNotConfigured, class)
	}
	if st.classFlags == nil {
		st.classFlags = make(map[Class]Flags)
	}
	st.classFlags[class] = flags
	return nil
}

func objectPath(bucket, key string) string { return bucket + "/" + key }

func (st *Store) event(kind EventKind, bucket, key string, err error) {
	if st.OnEvent != nil {
		st.OnEvent(Event{Kind: kind, Bucket: bucket, Key: key, Err: err})
	}
}

// PutSealed writes an object for an account. With Write on, it is sealed
// first, and if sealing fails nothing is written.
func (st *Store) PutSealed(ctx context.Context, class Class, account, bucket, key string, plain []byte, contentType string) error {
	if IsSealedObject(plain) {
		return ErrAlreadySealed
	}
	if err := st.checkAccount(account, bucket, key); err != nil {
		return err
	}
	if !st.FlagsFor(class).Write {
		st.event(EventPlainWrite, bucket, key, nil)
		return st.blob.PutBlob(ctx, bucket, key, plain, contentType)
	}
	sealed, err := st.sealChecked(ctx, class, account, bucket, key, plain)
	if err != nil {
		return err
	}
	return st.blob.PutBlob(ctx, bucket, key, sealed, sealedContentType)
}

const sealedContentType = "application/octet-stream"

// GetOpened reads an object of an account and returns its plain content,
// whether it is stored sealed or still plain.
//
// A sealed object must have been sealed as class: one sealed as another
// class is ErrWrongClass.
func (st *Store) GetOpened(ctx context.Context, class Class, account, bucket, key string) ([]byte, error) {
	if err := st.checkAccount(account, bucket, key); err != nil {
		return nil, err
	}
	data, etag, err := st.blob.GetBlob(ctx, bucket, key)
	if err != nil {
		return nil, err
	}
	if IsSealedObject(data) {
		if st.sealer == nil {
			return nil, ErrNotConfigured
		}
		plain, _, err := st.sealer.OpenObject(ctx, class, account, objectPath(bucket, key), data)
		return plain, err
	}
	flags := st.FlagsFor(class)
	if !flags.AllowPlaintext {
		return nil, ErrPlaintext
	}
	if st.Legacy != nil {
		if data, err = st.Legacy(ctx, class, account, bucket, key, data); err != nil {
			return nil, err
		}
	}
	st.event(EventPlainRead, bucket, key, nil)
	if flags.SealOnRead {
		st.sealAfterRead(ctx, class, account, bucket, key, data, etag)
	}
	return data, nil
}

// sealAfterRead seals a plain object in place. It never fails the read that
// led to it: the caller already has the content.
//
// The caller is waiting for its data, so this step has a short time limit
// of its own, and after a failure it rests: with the key service down, one
// read in a minute pays the wait, not every read.
func (st *Store) sealAfterRead(ctx context.Context, class Class, account, bucket, key string, plain []byte, etag string) {
	cond, ok := st.blob.(ConditionalBlobStore)
	if !ok || etag == "" {
		st.event(EventSealOnReadSkipped, bucket, key, ErrNoConditionalWrite)
		return
	}
	if until, ok := st.pauses.Load(class); ok && time.Now().UnixNano() < until.(int64) {
		st.event(EventSealOnReadSkipped, bucket, key, errPaused)
		return
	}
	limit := st.SealOnReadTimeout
	if limit <= 0 {
		limit = DefaultSealOnReadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	sealed, err := st.sealChecked(ctx, class, account, bucket, key, plain)
	if err == nil {
		err = cond.PutBlobIfMatch(ctx, bucket, key, sealed, sealedContentType, etag)
	}
	switch {
	case err == nil:
		st.event(EventSealedOnRead, bucket, key, nil)
	case errors.Is(err, ErrChanged):
		st.event(EventSealOnReadSkipped, bucket, key, err) // someone wrote a newer one: leave it
	default:
		// A fault of this one object or account must not stop the others
		// from being sealed.
		if !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrNoAccountKey) && !errors.Is(err, ErrKeyDestroyed) {
			st.pauses.Store(class, time.Now().Add(sealOnReadPause).UnixNano())
		}
		st.event(EventSealOnReadFailed, bucket, key, err)
	}
}

var errPaused = errors.New("resting after a failure")

// sealChecked seals plain and proves, before anything is written, that the
// result opens to the same bytes.
func (st *Store) sealChecked(ctx context.Context, class Class, account, bucket, key string, plain []byte) ([]byte, error) {
	if st.sealer == nil {
		return nil, ErrNotConfigured
	}
	path := objectPath(bucket, key)
	sealed, err := st.sealer.SealObject(ctx, class, account, path, plain)
	if err != nil {
		return nil, err
	}
	back, wasSealed, err := st.sealer.OpenObject(ctx, class, account, path, sealed)
	if err != nil {
		return nil, fmt.Errorf("seal: self-check: %w", err)
	}
	if !wasSealed || !bytes.Equal(back, plain) {
		return nil, errors.New("seal: self-check: sealed object does not open to the original")
	}
	return sealed, nil
}

// SealInPlace seals the object at bucket/key if it is still plain, and
// reports whether it did. It is the step of the one-off backfill, and it is
// safe to run again: a sealed object is left alone.
//
// It writes only on the condition that the object did not change since it
// was read, and returns ErrChanged if it did. On storage that cannot do
// that it refuses with ErrNoConditionalWrite: writing anyway could put an
// old copy over a newer one. It also refuses while Write is off
// (ErrWriteOff): what is written meanwhile would stay plain.
//
// After writing, it reads the object back and opens it.
func (st *Store) SealInPlace(ctx context.Context, class Class, account, bucket, key string) (sealedNow bool, err error) {
	if st.sealer == nil {
		return false, ErrNotConfigured
	}
	if !st.FlagsFor(class).Write {
		return false, ErrWriteOff
	}
	if err := st.checkAccount(account, bucket, key); err != nil {
		return false, err
	}
	cond, ok := st.blob.(ConditionalBlobStore)
	if !ok {
		return false, ErrNoConditionalWrite
	}
	data, etag, err := st.blob.GetBlob(ctx, bucket, key)
	if err != nil {
		return false, err
	}
	if IsSealedObject(data) {
		return false, nil
	}
	if etag == "" {
		return false, ErrNoConditionalWrite
	}
	if st.Legacy != nil {
		if data, err = st.Legacy(ctx, class, account, bucket, key, data); err != nil {
			return false, err
		}
	}
	sealed, err := st.sealChecked(ctx, class, account, bucket, key, data)
	if err != nil {
		return false, err
	}
	if err := cond.PutBlobIfMatch(ctx, bucket, key, sealed, sealedContentType, etag); err != nil {
		return false, err
	}
	stored, _, err := st.blob.GetBlob(ctx, bucket, key)
	if err != nil {
		return true, fmt.Errorf("seal: read back: %w", err)
	}
	back, wasSealed, err := st.sealer.OpenObject(ctx, class, account, objectPath(bucket, key), stored)
	if err != nil {
		return true, fmt.Errorf("seal: read back: %w", err)
	}
	if !wasSealed {
		// Someone put a plain copy there since our write: a writer that
		// does not seal yet is still running.
		return true, errors.New("seal: read back: the stored object is plain again")
	}
	if bytes.Equal(stored, sealed) && !bytes.Equal(back, data) {
		return true, errors.New("seal: read back: stored object does not open to the original")
	}
	// If stored is not what we wrote, a newer sealed copy replaced it in
	// the meantime, and it opens: nothing more to check.
	return true, nil
}

// Copy copies an object to another place, possibly of another account. It
// opens the source and seals it again for the destination: a sealed object
// copied byte for byte would not open at its new path, on purpose.
//
// A source that is sealed is never written plain: its copy is sealed even
// while Write is off.
func (st *Store) Copy(ctx context.Context, class Class, srcAccount, srcBucket, srcKey, dstAccount, dstBucket, dstKey, contentType string) error {
	if err := st.checkAccount(srcAccount, srcBucket, srcKey); err != nil {
		return err
	}
	if err := st.checkAccount(dstAccount, dstBucket, dstKey); err != nil {
		return err
	}
	data, _, err := st.blob.GetBlob(ctx, srcBucket, srcKey)
	if err != nil {
		return err
	}
	if !IsSealedObject(data) {
		if !st.FlagsFor(class).AllowPlaintext {
			return ErrPlaintext
		}
		if st.Legacy != nil {
			return fmt.Errorf("%w: Copy cannot handle an object in an older encryption", ErrInvalid)
		}
		return st.PutSealed(ctx, class, dstAccount, dstBucket, dstKey, data, contentType)
	}
	if st.sealer == nil {
		return ErrNotConfigured
	}
	plain, _, err := st.sealer.OpenObject(ctx, class, srcAccount, objectPath(srcBucket, srcKey), data)
	if err != nil {
		return err
	}
	sealed, err := st.sealChecked(ctx, class, dstAccount, dstBucket, dstKey, plain)
	if err != nil {
		return err
	}
	return st.blob.PutBlob(ctx, dstBucket, dstKey, sealed, sealedContentType)
}
