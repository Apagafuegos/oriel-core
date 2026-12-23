//! Purpose-separated [`UserKey`] subkey derivation via HKDF-SHA-512.
//!
//! Each derived subkey is wrapped in its own distinct Rust type so keys for
//! unrelated purposes (for example, [`DomainIndexKey`] vs [`ItemWrapKey`] vs
//! [`LocalDbKey`]) cannot be accidentally swapped at call sites.
//!
//! # HKDF-SHA-512 Construction
//!
//! - `salt = "pk-user-subkey-salt-v1"` (22 ASCII bytes)
//! - `prk  = HKDF-SHA-512-Extract(salt, ikm = UserKey (32 B))`
//! - `info = "pk-user-subkey-v1" || 0x01 || u16_be(label.len()) || label_utf8 || u16_be(32)`
//! - `subkey = HKDF-SHA-512-Expand(prk, info, 32)`

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::keys::{KEY_LEN, SecretBytes, UserKey, WrappingKey};

/// Domain-separation HKDF-SHA-512 salt for all [`UserKey`] subkeys.
pub const USER_SUBKEY_SALT: &str = "pk-user-subkey-salt-v1";

/// Domain-separation HKDF-SHA-512 info prefix for all [`UserKey`] subkeys.
pub const USER_SUBKEY_INFO_DOMAIN: &str = "pk-user-subkey-v1";

/// Protocol version byte bound into [`UserKey`] subkey HKDF info.
pub const USER_SUBKEY_VERSION_V1: u8 = 1;

/// Subkey label for [`ItemWrapKey`] (wraps per-item DEKs).
pub const SUBKEY_LABEL_ITEM_WRAP: &str = "pk-item-wrap-v1";

/// Subkey label for [`LocalDbKey`] (SQLCipher local database key).
pub const SUBKEY_LABEL_LOCAL_DB: &str = "pk-local-db-v1";

/// Subkey label for [`DomainIndexKey`] (HMAC-SHA256 key for `hmac_domain_index`).
pub const SUBKEY_LABEL_DOMAIN_INDEX: &str = "pk-domain-index-v1";

/// Subkey label for [`ReuseIndexKey`] (HMAC-SHA256 key for local reused-password detection).
pub const SUBKEY_LABEL_REUSE_INDEX: &str = "pk-reuse-index-v1";

/// Subkey label for [`HybridKeypairWrapKey`] (wraps `UserHybridKeypair` private seeds).
pub const SUBKEY_LABEL_HYBRID_KEYPAIR_WRAP: &str = "pk-hybrid-keypair-wrap-v1";

/// Canonical `EnvelopeContext::item_id` when wrapping `UserHybridKeypair` seeds
/// under [`HybridKeypairWrapKey`].
pub const HYBRID_KEYPAIR_WRAP_ITEM_ID: &str = "user-hybrid-keypair-v1";

/// Canonical `EnvelopeContext::field_path` when wrapping `UserHybridKeypair`
/// seeds under [`HybridKeypairWrapKey`].
pub const HYBRID_KEYPAIR_WRAP_FIELD_PATH: &str = "hybrid-keypair";

macro_rules! define_wrapping_subkey_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name {
            inner: WrappingKey,
        }

        impl $name {
            const fn from_secret_bytes(bytes: SecretBytes<KEY_LEN>) -> Self {
                Self {
                    inner: WrappingKey::from_secret_bytes(bytes),
                }
            }

            /// Borrow this subkey as a [`WrappingKey`] for `CipherEnvelope`
            /// seal/open operations.
            #[must_use]
            pub const fn as_wrapping_key(&self) -> &WrappingKey {
                &self.inner
            }

            /// Borrow the underlying 32-byte key material explicitly.
            #[must_use]
            pub const fn expose(&self) -> &[u8; KEY_LEN] {
                self.inner.expose()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "([REDACTED])"))
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.inner == other.inner
            }
        }

        impl Eq for $name {}
    };
}

macro_rules! define_non_wrapping_subkey_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name {
            inner: SecretBytes<KEY_LEN>,
        }

        impl $name {
            const fn from_secret_bytes(inner: SecretBytes<KEY_LEN>) -> Self {
                Self { inner }
            }

            /// Borrow the underlying 32-byte key material explicitly.
            #[must_use]
            pub const fn expose(&self) -> &[u8; KEY_LEN] {
                self.inner.expose()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "([REDACTED])"))
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.inner == other.inner
            }
        }

        impl Eq for $name {}
    };
}

define_wrapping_subkey_type!(
    /// 256-bit subkey derived from [`UserKey`] under `"pk-item-wrap-v1"` for
    /// wrapping per-item DEKs inside `CipherEnvelope` (`kdf_id = 0`).
    ItemWrapKey
);

define_non_wrapping_subkey_type!(
    /// 256-bit subkey derived from [`UserKey`] under `"pk-local-db-v1"` for
    /// keying the local `oriel-store` SQLCipher database.
    ///
    /// Intentionally cannot be converted to a [`WrappingKey`].
    LocalDbKey
);

define_non_wrapping_subkey_type!(
    /// 256-bit subkey derived from [`UserKey`] under `"pk-domain-index-v1"`
    /// for computing HMAC-SHA256 `hmac_domain_index(etld1)` entries.
    ///
    /// Intentionally cannot be converted to a [`WrappingKey`].
    DomainIndexKey
);

define_non_wrapping_subkey_type!(
    /// 256-bit subkey derived from [`UserKey`] under `"pk-reuse-index-v1"`
    /// for computing HMAC-SHA256 local reused-password detection hashes.
    ///
    /// Intentionally cannot be converted to a [`WrappingKey`].
    ReuseIndexKey
);

define_wrapping_subkey_type!(
    /// 256-bit subkey derived from [`UserKey`] under
    /// `"pk-hybrid-keypair-wrap-v1"` for wrapping `UserHybridKeypair`
    /// (`XWingSecretKey` + `HybridSigningKey` seeds) inside a `CipherEnvelope`
    /// (`kdf_id = 0`).
    HybridKeypairWrapKey
);

/// Complete set of purpose-separated 256-bit subkeys derived from a single
/// [`UserKey`].
///
/// Zeroizes every contained subkey on drop, omits `Clone` and `Display`, and
/// redacts `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UserSubkeys {
    item_wrap_key: ItemWrapKey,
    local_db_key: LocalDbKey,
    domain_index_key: DomainIndexKey,
    reuse_index_key: ReuseIndexKey,
    hybrid_keypair_wrap_key: HybridKeypairWrapKey,
}

impl UserSubkeys {
    /// Borrow the [`ItemWrapKey`].
    #[must_use]
    pub const fn item_wrap_key(&self) -> &ItemWrapKey {
        &self.item_wrap_key
    }

    /// Borrow the [`LocalDbKey`].
    #[must_use]
    pub const fn local_db_key(&self) -> &LocalDbKey {
        &self.local_db_key
    }

    /// Borrow the [`DomainIndexKey`].
    #[must_use]
    pub const fn domain_index_key(&self) -> &DomainIndexKey {
        &self.domain_index_key
    }

    /// Borrow the [`ReuseIndexKey`].
    #[must_use]
    pub const fn reuse_index_key(&self) -> &ReuseIndexKey {
        &self.reuse_index_key
    }

    /// Borrow the [`HybridKeypairWrapKey`].
    #[must_use]
    pub const fn hybrid_keypair_wrap_key(&self) -> &HybridKeypairWrapKey {
        &self.hybrid_keypair_wrap_key
    }
}

impl fmt::Debug for UserSubkeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserSubkeys([REDACTED])")
    }
}

impl PartialEq for UserSubkeys {
    fn eq(&self, other: &Self) -> bool {
        self.item_wrap_key == other.item_wrap_key
            && self.local_db_key == other.local_db_key
            && self.domain_index_key == other.domain_index_key
            && self.reuse_index_key == other.reuse_index_key
            && self.hybrid_keypair_wrap_key == other.hybrid_keypair_wrap_key
    }
}

impl Eq for UserSubkeys {}

impl UserKey {
    /// Derive the 256-bit [`ItemWrapKey`] (`"pk-item-wrap-v1"`).
    pub fn derive_item_wrap_key(&self) -> Result<ItemWrapKey, CryptoError> {
        let raw = derive_single_subkey(self, SUBKEY_LABEL_ITEM_WRAP)?;
        Ok(ItemWrapKey::from_secret_bytes(raw))
    }

    /// Derive the 256-bit [`LocalDbKey`] (`"pk-local-db-v1"`).
    pub fn derive_local_db_key(&self) -> Result<LocalDbKey, CryptoError> {
        let raw = derive_single_subkey(self, SUBKEY_LABEL_LOCAL_DB)?;
        Ok(LocalDbKey::from_secret_bytes(raw))
    }

    /// Derive the 256-bit [`DomainIndexKey`] (`"pk-domain-index-v1"`).
    pub fn derive_domain_index_key(&self) -> Result<DomainIndexKey, CryptoError> {
        let raw = derive_single_subkey(self, SUBKEY_LABEL_DOMAIN_INDEX)?;
        Ok(DomainIndexKey::from_secret_bytes(raw))
    }

    /// Derive the 256-bit [`ReuseIndexKey`] (`"pk-reuse-index-v1"`).
    pub fn derive_reuse_index_key(&self) -> Result<ReuseIndexKey, CryptoError> {
        let raw = derive_single_subkey(self, SUBKEY_LABEL_REUSE_INDEX)?;
        Ok(ReuseIndexKey::from_secret_bytes(raw))
    }

    /// Derive the 256-bit [`HybridKeypairWrapKey`]
    /// (`"pk-hybrid-keypair-wrap-v1"`).
    pub fn derive_hybrid_keypair_wrap_key(&self) -> Result<HybridKeypairWrapKey, CryptoError> {
        let raw = derive_single_subkey(self, SUBKEY_LABEL_HYBRID_KEYPAIR_WRAP)?;
        Ok(HybridKeypairWrapKey::from_secret_bytes(raw))
    }

    /// Derive all five purpose-separated subkeys in one HKDF-SHA-512 extraction
    /// step, zeroizing the intermediate PRK immediately after expansion.
    pub fn derive_subkeys(&self) -> Result<UserSubkeys, CryptoError> {
        let (mut prk, hkdf) =
            Hkdf::<Sha512>::extract(Some(USER_SUBKEY_SALT.as_bytes()), self.expose());

        let result = (|| {
            let item_wrap_key =
                ItemWrapKey::from_secret_bytes(expand_subkey(&hkdf, SUBKEY_LABEL_ITEM_WRAP)?);
            let local_db_key =
                LocalDbKey::from_secret_bytes(expand_subkey(&hkdf, SUBKEY_LABEL_LOCAL_DB)?);
            let domain_index_key =
                DomainIndexKey::from_secret_bytes(expand_subkey(&hkdf, SUBKEY_LABEL_DOMAIN_INDEX)?);
            let reuse_index_key =
                ReuseIndexKey::from_secret_bytes(expand_subkey(&hkdf, SUBKEY_LABEL_REUSE_INDEX)?);
            let hybrid_keypair_wrap_key = HybridKeypairWrapKey::from_secret_bytes(expand_subkey(
                &hkdf,
                SUBKEY_LABEL_HYBRID_KEYPAIR_WRAP,
            )?);
            Ok(UserSubkeys {
                item_wrap_key,
                local_db_key,
                domain_index_key,
                reuse_index_key,
                hybrid_keypair_wrap_key,
            })
        })();

        prk.zeroize();
        result
    }
}

fn derive_single_subkey(
    user_key: &UserKey,
    label: &str,
) -> Result<SecretBytes<KEY_LEN>, CryptoError> {
    let (mut prk, hkdf) =
        Hkdf::<Sha512>::extract(Some(USER_SUBKEY_SALT.as_bytes()), user_key.expose());
    let result = expand_subkey(&hkdf, label);
    prk.zeroize();
    result
}

fn expand_subkey(hkdf: &Hkdf<Sha512>, label: &str) -> Result<SecretBytes<KEY_LEN>, CryptoError> {
    let label_len_be = u16::try_from(label.len())
        .map_err(|_| CryptoError::KeyDerivationFailed)?
        .to_be_bytes();
    let out_len_be = u16::try_from(KEY_LEN)
        .map_err(|_| CryptoError::KeyDerivationFailed)?
        .to_be_bytes();
    let version = [USER_SUBKEY_VERSION_V1];

    let mut out = SecretBytes::<KEY_LEN>::from_array([0u8; KEY_LEN]);
    hkdf.expand_multi_info(
        &[
            USER_SUBKEY_INFO_DOMAIN.as_bytes(),
            &version,
            &label_len_be,
            label.as_bytes(),
            &out_len_be,
        ],
        out.expose_mut(),
    )
    .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(out)
}
