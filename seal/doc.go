// Package seal encrypts customer secrets before they are stored, and opens
// them again for the services that are allowed to.
//
// It uses envelope encryption with three levels of keys.
//
//	root key      in the key service (OpenBao / Vault transit); never leaves it
//	  wraps
//	account key   random 256-bit, one per account and data class; stored wrapped
//	  wraps
//	data key      random 256-bit, one per object or field; stored inside the sealed data
//	  encrypts
//	object/field  AES-256-GCM
//
// Everything at rest is symmetric AES-256, which keeps its strength against
// known quantum attacks. No public-key algorithm is used to protect stored
// data, so there is nothing here for a future quantum computer to break.
//
// # Backward compatibility
//
// Sealed data is self-describing. A sealed object starts with the eight bytes
// "LYRSEAL1" and a sealed field starts with "lyrseal:v1:", so a reader can
// always tell sealed data from the plain data written before this package
// existed. While AllowPlaintext is on, plain data is returned unchanged.
//
// [Store] adds the storage side: with every switch at its default it reads
// and writes exactly as before. With Flags.Write on it seals what it writes,
// and with Flags.SealOnRead on it also seals a plain object in place after
// reading it.
//
// # Rules
//
//   - Keys are never logged and never returned to callers.
//   - A write that cannot be sealed fails. It is never written plain instead.
//   - Standard library cryptography only.
package seal
