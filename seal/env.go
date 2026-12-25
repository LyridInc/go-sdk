package seal

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Environment variables that say how a service reaches the key service.
// Every Lyrid service reads the same names, so one set of settings in the
// deployment is enough.
const (
	EnvKeyServiceAddr      = "SEAL_KEYSERVICE_ADDR"       // https://… of OpenBao; unset: no key service
	EnvKeyServiceMount     = "SEAL_KEYSERVICE_MOUNT"      // transit mount, default "transit"
	EnvKeyServiceAuthMount = "SEAL_KEYSERVICE_AUTH_MOUNT" // JWT auth mount, for example "jwt-<cluster>"; default "jwt"
	EnvKeyServiceRole      = "SEAL_KEYSERVICE_ROLE"       // role to log in as; required with the address
	EnvKeyServiceTokenFile = "SEAL_KEYSERVICE_TOKEN_FILE" // projected service-account token; default DefaultTokenFile
	EnvKeyServiceEnv       = "SEAL_KEYSERVICE_ENV"        // environment in the key names; default: R2_BUCKET_ENV
	EnvKeyServicePlainHTTP = "SEAL_KEYSERVICE_PLAIN_HTTP" // "true" allows http://; refused in production and staging
	EnvDevStaticKey        = "SEAL_DEV_STATIC_KEY"        // base64 of 32 bytes; local development only
	EnvNoCreate            = "SEAL_NO_CREATE"             // "true": this service never creates an account key
)

// DefaultTokenFile is where a deployment should mount the projected
// service-account token whose audience is the key service.
const DefaultTokenFile = "/var/run/secrets/lyrid/keyservice/token"

// KeyServiceFromEnv builds the KeyService the environment describes.
//
// It returns nil and no error when nothing is configured: a service can
// then still read and write plain objects (see NewStore), which is how the
// code ships before the key service exists.
func KeyServiceFromEnv() (KeyService, error) {
	addr := strings.TrimSpace(os.Getenv(EnvKeyServiceAddr))
	dev := strings.TrimSpace(os.Getenv(EnvDevStaticKey))
	switch {
	case addr != "" && dev != "":
		return nil, fmt.Errorf("%w: set %s or %s, not both", ErrInvalid, EnvKeyServiceAddr, EnvDevStaticKey)
	case addr == "" && dev == "":
		return nil, nil
	case dev != "":
		key, err := base64.StdEncoding.DecodeString(dev)
		if err != nil {
			return nil, fmt.Errorf("%w: %s is not base64", ErrInvalid, EnvDevStaticKey)
		}
		defer wipe(key)
		ks, err := NewStaticKeyService(key) // refuses production and staging
		if err != nil {
			return nil, err
		}
		return ks, nil
	}

	plainHTTP, err := envBool(EnvKeyServicePlainHTTP, false)
	if err != nil {
		return nil, err
	}
	if plainHTTP && protectedEnv() != "" {
		return nil, fmt.Errorf("%w: %s must not be set when %s", ErrInvalid, EnvKeyServicePlainHTTP, protectedEnv())
	}
	role := strings.TrimSpace(os.Getenv(EnvKeyServiceRole))
	if role == "" {
		return nil, fmt.Errorf("%w: %s is required with %s", ErrInvalid, EnvKeyServiceRole, EnvKeyServiceAddr)
	}
	env := strings.TrimSpace(os.Getenv(EnvKeyServiceEnv))
	if env == "" {
		env = strings.TrimSpace(os.Getenv("R2_BUCKET_ENV"))
	}
	if env == "" {
		return nil, fmt.Errorf("%w: %s (or R2_BUCKET_ENV) is required with %s", ErrInvalid, EnvKeyServiceEnv, EnvKeyServiceAddr)
	}
	tokenFile := strings.TrimSpace(os.Getenv(EnvKeyServiceTokenFile))
	if tokenFile == "" {
		tokenFile = DefaultTokenFile
	}
	login := &JWTLogin{
		Address:        addr,
		Mount:          os.Getenv(EnvKeyServiceAuthMount),
		Role:           role,
		TokenFile:      tokenFile,
		AllowPlainHTTP: plainHTTP,
	}
	ks, err := NewTransitKeyService(TransitConfig{
		Address:        addr,
		Mount:          os.Getenv(EnvKeyServiceMount),
		Env:            env,
		Tokens:         login,
		AllowPlainHTTP: plainHTTP,
	})
	if err != nil {
		return nil, err // not ks: a nil pointer inside an interface is not nil
	}
	return ks, nil
}

// Classes lists the classes this package names. StoreFromEnv reads the
// switches of each of them.
func Classes() []Class {
	return []Class{ClassKubeconfig, ClassInfra, ClassCerts, ClassFields, ClassContent}
}

// checkSwitchNames refuses a class switch whose ending is not a class, such
// as SEAL_WRITE_CERT: it would be ignored, and the class would stay plain
// without anyone noticing.
func checkSwitchNames(classes []Class) error {
	known := make(map[string]bool)
	for _, class := range append(Classes(), classes...) {
		known[classEnvName(class)] = true
	}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.TrimSpace(value) == "" {
			continue
		}
		for _, base := range []string{"SEAL_WRITE_", "SEAL_ON_READ_", "SEAL_ALLOW_PLAINTEXT_"} {
			if ending, ok := strings.CutPrefix(name, base); ok && !known[ending] {
				return fmt.Errorf("%w: %s: %q is not a class", ErrInvalid, name, ending)
			}
		}
	}
	return nil
}

// StoreFromEnv builds a Store from the environment: the switches from
// FlagsFromEnv, those of single classes from FlagsFromEnvFor, and the key
// service from KeyServiceFromEnv.
//
// classes are the classes this service stores. Only their own switches are
// read, so a setting meant for another service's class (SEAL_WRITE_KC in a
// service that keeps only certificates) changes nothing here. With none
// given, the switches of every class this package names are read.
//
// accounts may be nil in a service that has no key service configured.
// noCreate is for services that must never create an account key (see
// Options.NoCreate); SEAL_NO_CREATE=true has the same effect.
//
// With no SEAL_* variable set, the Store reads and writes plain objects
// exactly as the service did before, and needs nothing else to exist.
func StoreFromEnv(blob BlobStore, accounts AccountKeys, noCreate bool, classes ...Class) (*Store, error) {
	if err := checkSwitchNames(classes); err != nil {
		return nil, err
	}
	flags, err := FlagsFromEnv()
	if err != nil {
		return nil, err
	}
	keys, err := KeyServiceFromEnv()
	if err != nil {
		return nil, err
	}
	if fromEnv, err := envBool(EnvNoCreate, false); err != nil {
		return nil, err
	} else if fromEnv {
		noCreate = true
	}
	var sealer *Sealer
	if keys != nil {
		if accounts == nil {
			return nil, fmt.Errorf("%w: a key service is configured but there is no account key store", ErrInvalid)
		}
		sealer, err = New(Options{Keys: keys, Accounts: accounts, AllowPlaintext: flags.AllowPlaintext, NoCreate: noCreate})
		if err != nil {
			return nil, err
		}
	}
	st, err := NewStore(blob, sealer, flags)
	if err != nil {
		return nil, err
	}
	if len(classes) == 0 {
		classes = Classes()
	}
	for _, class := range classes {
		own, err := FlagsFromEnvFor(class)
		if err != nil {
			return nil, err
		}
		if own == flags {
			continue
		}
		if err := st.SetClassFlags(class, own); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// HasSealer reports whether this Store can seal and open, that is, whether
// a key service was configured.
func (st *Store) HasSealer() bool { return st.sealer != nil }

// protectedEnv returns a description of the setting that marks this process
// as production or staging, or "" when nothing does.
func protectedEnv() string {
	for _, name := range []string{"ENV_CONFIG", "R2_BUCKET_ENV"} {
		v := strings.TrimSpace(os.Getenv(name))
		switch strings.ToLower(v) {
		case "prod", "production", "staging", "stage":
			return name + "=" + v
		}
	}
	// A service may have neither of those and only the name of its bucket,
	// which starts with the environment ("prod-certs").
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("R2_BUCKETNAME"))); v != "" {
		for _, env := range []string{"prod", "production", "staging", "stage"} {
			if strings.HasPrefix(v, env+"-") {
				return "R2_BUCKETNAME=" + v
			}
		}
	}
	return ""
}

// Check proves that this Store can use the key service for a class: it
// wraps a random value and unwraps it again. It stores nothing. Call it at
// start-up when sealing is on, so that a missing permission shows up in the
// log and not in a customer's request.
func (st *Store) Check(ctx context.Context, class Class) error {
	if st.sealer == nil {
		return ErrNotConfigured
	}
	if !validClass(class) {
		return fmt.Errorf("%w: class", ErrInvalid)
	}
	if st.sealer.noCreate {
		return fmt.Errorf("%w: Check wraps a value, which a service that only reads may not do", ErrInvalid)
	}
	probe := make([]byte, keySize)
	if _, err := io.ReadFull(st.sealer.rand, probe); err != nil {
		return err
	}
	wrapped, err := st.sealer.keys.Wrap(ctx, class, probe)
	if err != nil {
		return fmt.Errorf("seal: key service wrap: %w", err)
	}
	back, err := st.sealer.keys.Unwrap(ctx, class, wrapped)
	if err != nil {
		return fmt.Errorf("seal: key service unwrap: %w", err)
	}
	defer wipe(back)
	if !equalKey(back, probe) {
		return errors.New("seal: key service returned a different value")
	}
	return nil
}
