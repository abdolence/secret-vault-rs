# Migrating from 3.4 to 3.5

secret-vault 3.5 is built on gcloud-sdk 0.35 and kms-aead 0.36, which use rustls instead of native-tls with `gcp-tls-roots`.
OpenSSL is in a build only with `azure-keyvault-native-tls` or `azure-kms-native-tls`.
No function, type or feature of secret-vault changes, and the vault keeps values in memory only, so no stored data needs to be migrated.

## TLS

- `gcp-tls-roots` keeps the CA certificates of the system, now through rustls;
- `gcp-tls-roots` no longer moves the Azure source and the Azure KMS encryption to native-tls, so they use the TLS their own feature selects. To keep native-tls, use `azure-keyvault-native-tls` and `azure-kms-native-tls`;
- with `gcp-secretmanager-base` or `gcp-kms-base` and `gcp-tls-roots`, install a default `CryptoProvider` with `CryptoProvider::install_default` before creating the source or the encryption. A provider feature of rustls alone is not enough.

The certificate changes are in the [migration guide of gcloud-sdk](https://github.com/abdolence/gcloud-sdk-rs/blob/v0.35.0/MIGRATING.md#from-034-to-035).

## kms-aead and gcloud-sdk

An application that depends on kms-aead or gcloud-sdk beside secret-vault moves to kms-aead 0.36 and gcloud-sdk 0.35 as well, since Cargo would otherwise build two copies of each crate.

# Migrating from 3.3 to 3.4

secret-vault 3.4 removes the features `hashicorp-vault-tls-ring` and `hashicorp-vault-transit-tls-ring`, so aws-lc-rs is the only TLS crypto provider of the HashiCorp Vault KV source and the Vault Transit encryption.
rustls, the TLS library of both, deprecated its ring crypto provider in 0.23.48 because the provider has no post-quantum key exchange (a TLS key exchange that stays secure against an attacker with a quantum computer), and drops it in rustls 0.24.
The vault keeps values in memory only, so no stored data needs to be migrated.

## Features

- replace `hashicorp-vault-tls-ring` with `hashicorp-vault-tls-aws-lc-rs`, or use `hashicorp-vault`, which enables it together with `hashicorp-vault-tls-roots`;
- replace `hashicorp-vault-transit-tls-ring` with `hashicorp-vault-transit-tls-aws-lc-rs`, or use `hashicorp-vault-transit`, which enables it together with `hashicorp-vault-transit-tls-roots`;
- the root store features, `-tls-roots` and `-tls-webpki`, are not affected;
- the `ring` feature is not affected: it selects the ring AEAD backend of the encryption and has no effect on the TLS provider.

Cargo refuses an unknown feature, so a build that still names a removed feature fails until the name is replaced.

An application that installs a default `CryptoProvider` for the GCP or Azure features with `rustls::crypto::ring::default_provider()` installs `rustls::crypto::aws_lc_rs::default_provider()` instead, since rustls 0.23.48 deprecates the ring function.

## kms-aead

secret-vault 3.4 is built on kms-aead 0.35, which removes the same ring TLS feature of its Vault Transit provider.
An application that depends on kms-aead beside secret-vault moves to kms-aead 0.35 as well, since Cargo would otherwise build two copies of the crate.

# Migrating from 3.2 to 3.3

secret-vault 3.3 is built on jiff 1.0, kms-aead 0.33 and gcloud-sdk 0.34.
No function, type or feature of secret-vault changes its shape, and the vault keeps values in memory only, so no stored data needs to be migrated.
The features, the minimum supported Rust version (1.99) and the encrypted values are the same as in 3.2.

## jiff

jiff 1.0 types appear in the public API of secret-vault:

- `SecretMetadata::cached_at`, `created_at` and `updated_at` are `jiff::Timestamp`;
- `SecretExpiration::ExpireTime` holds a `jiff::Timestamp` and `SecretExpiration::Ttl` a `jiff::SignedDuration`.

An application that names these types, or passes them to its own code, moves its `jiff` dependency to `"1"`, since a `Timestamp` of jiff 0.2 is a different type and does not compile in their place.
jiff 1.0 renames `Zoned` to `ZonedDateTime` and `to_zoned` to `to_zoned_datetime`, `Timestamp - Timestamp` returns a `SignedDuration`, and the conversion from a `Timestamp` to a `SystemTime` is fallible.
The [jiff changelog](https://github.com/BurntSushi/jiff/blob/master/CHANGELOG.md) lists the other changes.

## kms-aead and gcloud-sdk

An application that depends on kms-aead or gcloud-sdk beside secret-vault moves to kms-aead 0.33 and gcloud-sdk 0.34 as well, since Cargo would otherwise build two copies of each crate.
The kms-aead types that secret-vault exposes are the same as in 3.2, and the [kms-aead migration guide](https://github.com/abdolence/kms-aead-rs/blob/master/MIGRATION.md) lists what changes between kms-aead 0.31 and 0.33.

gcloud-sdk 0.34 depends on `google-cloud-auth` 1.19, which depends on jiff 0.2, so a build compiles both versions of jiff with the GCP features.
No type of jiff 0.2 is exposed, so the second copy only costs build time.

# Migrating from 3.1 to 3.2

secret-vault 3.2 is built on kms-aead 0.31.
The vault keeps values in memory only, so no stored data needs to be migrated.
The features, the minimum supported Rust version (1.99) and the encrypted values are the same as in 3.1.

## kms-aead

An application that depends on kms-aead beside secret-vault moves to kms-aead 0.31 as well, since the types below are kms-aead's own and Cargo would otherwise build two copies of the crate:

- `backends::AeadBackend`, `Ring`, `AwsLc` and `RustCrypto`;
- `encryption::AeadAlgorithm`;
- the key references, options and algorithm of the KMS encryptions: `gcp::GcpKmsKeyRef`, `aws::AwsKmsKeyRef`, `azure::AzureKmsKeyRef`, `azure::AzureKmsProviderOptions`, `azure::AzureKmsAlgorithm`, `hashicorp::HcVaultTransitKeyRef`, `hashicorp::HcVaultTransitProviderOptions` and `hashicorp::HcVaultTransitToken`;
- the `From` and `TryFrom` conversions between `EncryptedSecretValue` and kms-aead's `Encrypted<SecretValue, F>`.

kms-aead 0.31 removes its `serde` and `serde-json` features. secret-vault never enabled them, so no feature of secret-vault changes.

The AWS sources, Secrets Manager and the KMS encryption, read the session of `aws login` in the default credentials chain.

## Renamed items

- `azure::KekVersion` is `azure::KmsKeyVersion`, the new name of the kms-aead type; the `kek_version` field of `AzureKmsKeyRef` and `with_kek_version` keep their names;
- a custom provider for `kms_encryption::SecretVaultKmsEnvelopeEncryption<P, B>` implements `KmsAeadDecryptionProvider` as well as `KmsAeadEncryptionProvider`, since kms-aead 0.31 moves `decrypt_data_encryption_key` into the first trait.

## Audit finding with the rustcrypto feature

The `rustcrypto` feature brings in the `rsa` crate through kms-aead 0.31, and `cargo audit` reports an advisory against it.
The advisory concerns private-key operations of a local asymmetric KEK on RustCrypto, which secret-vault does not use, so a project that audits its dependencies lists it as ignored.

# Migrating from 2.x to 3.1

secret-vault 3.1 is built on kms-aead 0.30 and no longer depends on ring.
The encryption runs on a crypto library a feature compiles in, and a type parameter of the encryption selects it: `Ring`, `AwsLc` or `RustCrypto` of `secret_vault::backends`.
The vault keeps values in memory only, so no stored data needs to be migrated.

Users of 3.0 follow the same guide: every 3.0 API that 3.1 changes is listed here, and the names that only 3.0 had are marked as such.

## Minimum Rust version

The minimum supported Rust version is 1.99, the version kms-aead 0.30 needs.

## Features

- `ring-aead-encryption` is replaced by the backend features `ring`, `aws-lc`, `aws-lc-fips` and `rustcrypto`, and a build may enable any number of them;
- the KMS encryption features (`gcp-kms`, `gcp-kms-base`, `aws-kms-encryption`, `azure-kms*` and `hashicorp-vault-transit*`) no longer enable ring and need a backend feature, without one kms-aead fails to compile with `kms-aead needs a crypto backend for its KMS providers`;
- `gcp-secretmanager` no longer enables ring, enable a backend feature with it for the encryption of stored values;
- `gcp-kms` no longer selects a TLS root store, enable `gcp`, `gcp-tls-roots` or `gcp-tls-webpki` with it, without one gcloud-sdk fails to compile with `cannot find ClientTlsConfig in tonic::transport`;
- `gcp-kms-tls-roots` and `gcp-kms-webpki` are removed, use `gcp-kms` with `gcp-tls-roots` or `gcp-tls-webpki`;
- `aws-kms` is removed, use `aws-kms-encryption`;
- `kms` and `kms-aead`, the feature of the optional dependency, are removed, the backend and KMS encryption features enable kms-aead themselves;
- `TempSecretGenSource` needs a backend feature instead of `ring-aead-encryption`;
- `opentelemetry` is new, it turns on the OpenTelemetry metrics of kms-aead for the KMS envelope encryption and the KMS calls, and needs a KMS encryption feature such as `gcp-kms`.

## Secret names and refs

`SecretName`, `SecretNamespace` and `SecretVersion` hold a `Cow<'static, str>`, so they can be created in `const` and `static` items:

- `value()` returns `&str` instead of `&String`, use `.to_string()` where a `String` is needed;
- `.value().as_str()` no longer compiles (`str::as_str` is unstable, error E0658), drop the `.as_str()`;
- `into_value()` is removed, use `.value().to_owned()` or `.to_string()` instead;
- `AsRef<str>` is removed, pass `.value()` where a function takes `impl AsRef<str>`;
- `value()` is an inherent method, since the types no longer implement `rvstruct::ValueStruct`, so remove `use rvstruct::ValueStruct` unless it is needed for `EncryptedSecretValue`;
- `SecretVaultRef::new`, `with_required`, `with_auto_refresh` and `with_allow_in_snapshots` are `const fn`.

Creating the types with `new()`, `"name".into()`, `String::into()` and `parse()`, and formatting them with `Display`, work as before.

## AEAD encryption

- `ring_encryption::SecretVaultRingAeadEncryption::new()` is `aead_encryption::SecretVaultAeadEncryption::<Ring>::new()`, or another backend;
- `SecretVaultRingAeadEncryption::with_algorithm(&ring::aead::CHACHA20_POLY1305)` is `SecretVaultAeadEncryption::<Ring>::with_algorithm(AeadAlgorithm::ChaCha20Poly1305)`;
- the default algorithm stays AES-256-GCM;
- the backend types `Ring`, `AwsLc` and `RustCrypto` and the `AeadBackend` trait are in the `backends` module, the path kms-aead 0.30 uses, so `use secret_vault::backends::AwsLc;`.

## KMS envelope encryption

- `GcpKmsEnvelopeEncryption` and `AwsKmsEnvelopeEncryption` are aliases of `kms_encryption::SecretVaultKmsEnvelopeEncryption<P, B>` with the KMS provider `P` and the backend `B`, and take the backend as a type parameter, for example `gcp::GcpKmsEnvelopeEncryption::<AwsLc>::new(&kms_key_ref).await?`;
- the encryptions for Azure Key Vault and HashiCorp Vault Transit, `azure::AzureKmsEnvelopeEncryption<B>` and `hashicorp::HcVaultTransitEnvelopeEncryption<B>`, take the backend the same way, and their constructors are not `async`, so the `.await` of 3.0 code goes;
- the 3.0 names `VaultTransitEnvelopeEncryption`, `VaultTransitKeyRef`, `VaultTransitProviderOptions` and `VaultTransitToken` are `HcVaultTransitEnvelopeEncryption`, `HcVaultTransitKeyRef`, `HcVaultTransitProviderOptions` and `HcVaultTransitToken`, the names of kms-aead 0.30;
- the 3.0 `azure::KmsKeyVersion` is `azure::KekVersion`, and the `key_version` field of `AzureKmsKeyRef` is `kek_version`, set with `with_kek_version`, the names of kms-aead 0.30;
- the `algorithm` of `AzureKmsProviderOptions` is `azure::AzureKmsAlgorithm` instead of the Azure SDK's `EncryptionAlgorithm`, with the variant names of kms-aead 0.30, for example `RsaOaepSha256` for `RsaOaep256`, and without `Rsa1_5`;
- `AzureKmsProviderOptions` and `HcVaultTransitProviderOptions` are `#[non_exhaustive]` in kms-aead 0.30, so a struct literal of 3.0 no longer compiles, build them with `new()` and the `with_*` setters;
- the AEAD encryption stores its values in kms-aead's `Bare` format and the KMS envelope encryption in its `Envelope` format, Tink's KMS envelope format.

## Custom encryption implementations

- the `From` conversions between `EncryptedSecretValue` and the kms-aead `CipherText` and `CipherTextWithEncryptedKey` are replaced by one pair for kms-aead 0.30's `Encrypted<SecretValue, F>` in any format `F`: `From<Encrypted<SecretValue, F>>` for `EncryptedSecretValue`, and `TryFrom<EncryptedSecretValue>` for `Encrypted<SecretValue, F>`. `TryFrom` checks the bytes against the layout of `F` and fails with `INVALID_CIPHER_TEXT_FORMAT` outside it. In a custom `SecretVaultEncryption` implementation, write `Encrypted::<SecretValue, Bare>::try_from(value)?` in place of `value.into()`;
- `SecretVaultKey::to_aad()` returns `&[u8]` instead of `Cow<'static, [u8]>`, pass `key.to_aad()` to kms-aead;
- implementations built on kms-aead types move to kms-aead 0.30 as well.

## Errors

- the code of an `EncryptionError` from kms-aead is the kms-aead error code, such as `DECRYPT` or `IncorrectKeyException` from AWS KMS, instead of the `Debug` text of the error;
- a kms-aead `NetworkError`, a KMS that could not be reached, timed out or throttled, is a `SecretVaultError::NetworkError` instead of an `EncryptionError`, with the same code, and it may be retried; permission, not-found and invalid-key failures stay `EncryptionError`s;
- a kms-aead `SystemError`, invalid provider options or a KMS client that cannot be built, is a `SecretVaultError::SystemError` instead of an `EncryptionError`, with the same code;
- the `From` conversion of the AWS SDK `SdkError` of `aws-sdk-kms` into `SecretVaultError` is removed, and with it the direct `aws-sdk-kms` dependency of `aws-kms-encryption`.

## Other changes

- `generate_secret_value` is removed, it took a ring `SystemRandom`;
- `TempSecretGenSource` takes the backend that generates the secrets as a type parameter, `TempSecretGenSource::<AwsLc>::with_options(options)?`, and with `aws-lc-fips` they come from the DRBG of the FIPS module;
- a printable temporary secret with an odd `key_len` has `key_len` characters instead of one less;
- `EncryptedSecretValue` prints `***` through `Debug` instead of its bytes;
- the defaults of the options are public constants, such as `TempSecretOptions::DEFAULT_PRINTABLE` and `hashicorp::HashiCorpVaultSourceOptions::DEFAULT_TIMEOUT`.
