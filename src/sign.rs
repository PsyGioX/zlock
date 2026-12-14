// zlock — подпись отправителя ML-DSA-65 (FIPS 204)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Подпись нужна потому, что режим `--to` даёт только конфиденциальность: любой, у кого есть публичный ключ
// получателя, мог бы создать архив «от чужого имени». ML-DSA-65 — постквантовая подпись (стойка к квантовому компьютеру).
// Секретный файл хранит 32-байтное зерно, зашифрованное паролем (Argon2id + ChaCha20-Poly1305), как и ключ получателя.

use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_dsa::{MlDsa65, Signature, SigningKey, VerifyingKey, B32};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const PUB_PREFIX: &str = "zlock-sigpub1:";
const SEC_MAGIC: &[u8; 8] = b"ZLKSIG1\0";
const SEC_HDR_LEN: usize = 8 + 16 + 12;
const SEED_LEN: usize = 32;
/// Контекст ML-DSA: подпись zlock нельзя выдать за подпись другого протокола.
const CTX: &[u8] = b"zlock-archive-v4";
pub const PUB_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;

type Vk = VerifyingKey<MlDsa65>;

pub struct SignPublic {
    raw: Vec<u8>,
}

impl SignPublic {
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != PUB_LEN {
            bail!(tr!(
                "invalid signing public key length",
                "неверная длина публичного ключа подписи"
            ));
        }
        Ok(Self { raw: raw.to_vec() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Короткий отпечаток ключа (первые 8 байт SHA-256).
    pub fn id(&self) -> String {
        hex::encode(&Sha256::digest(&self.raw)[..8])
    }

    pub fn encode(&self) -> String {
        format!(
            "{PUB_PREFIX}{}\n# zlock ML-DSA-65 signature key · GitHub.com/PsyGioX\n",
            hex::encode(&self.raw)
        )
    }

    pub fn decode(s: &str) -> Result<Self> {
        let line = s.lines().next().unwrap_or_default().trim();
        let h = line.strip_prefix(PUB_PREFIX).context(tr!(
            "not a zlock signing public key",
            "это не публичный ключ подписи zlock"
        ))?;
        Self::from_bytes(&hex::decode(h).context(tr!("the key is corrupted", "ключ повреждён"))?)
    }

    /// `true` — подпись верна для `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(enc) = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&self.raw[..]) else {
            return false;
        };
        let vk = Vk::decode(&enc);
        let Ok(enc_sig) = ml_dsa::EncodedSignature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        let Some(s) = Signature::<MlDsa65>::decode(&enc_sig) else {
            return false;
        };
        vk.verify_with_context(msg, CTX, &s)
    }
}

pub struct SigningBundle {
    kp: SigningKey<MlDsa65>,
    pub public: SignPublic,
}

impl SigningBundle {
    fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self> {
        let mut xi = B32::default();
        xi.as_mut_slice().copy_from_slice(seed);
        let kp = SigningKey::<MlDsa65>::from_seed(&xi);
        let raw = kp.expanded_key().verifying_key().encode().to_vec();
        Ok(Self {
            kp,
            public: SignPublic::from_bytes(&raw)?,
        })
    }

    /// Детерминированная подпись (ML-DSA, FIPS 204, контекст zlock).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let s = self
            .kp
            .expanded_key()
            .sign_deterministic(msg, CTX)
            .map_err(|_| anyhow!(tr!("could not sign", "не удалось подписать")))?;
        Ok(s.encode().to_vec())
    }
}

/// Создаёт ключ подписи. Секретный файл: MAGIC ‖ salt ‖ nonce ‖ ChaCha20-Poly1305(seed); заголовок — AAD.
pub fn keygen(password: &str) -> Result<(Vec<u8>, SigningBundle)> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    OsRng.fill_bytes(&mut seed[..]);
    let kb = SigningBundle::from_seed(&seed)?;
    let mut hdr = SEC_MAGIC.to_vec();
    let mut rnd = [0u8; 28];
    OsRng.fill_bytes(&mut rnd);
    hdr.extend_from_slice(&rnd);
    let k = crate::pq::wrap_key(password, &hdr[8..24])?;
    let key = Key::try_from(k.as_slice()).map_err(|_| anyhow!("key"))?;
    let nonce = Nonce::try_from(&hdr[24..36]).map_err(|_| anyhow!("nonce"))?;
    let ct = ChaCha20Poly1305::new(&key)
        .encrypt(
            &nonce,
            Payload {
                msg: &seed[..],
                aad: &hdr,
            },
        )
        .map_err(|_| anyhow!(tr!("could not encrypt the key", "не удалось зашифровать ключ")))?;
    hdr.extend_from_slice(&ct);
    Ok((hdr, kb))
}

pub fn load_secret(file: &[u8], password: &str) -> Result<SigningBundle> {
    if file.len() != SEC_HDR_LEN + SEED_LEN + 16 || !file.starts_with(SEC_MAGIC) {
        bail!(tr!("not a zlock signing key", "это не ключ подписи zlock"));
    }
    let (hdr, ct) = file.split_at(SEC_HDR_LEN);
    let k = crate::pq::wrap_key(password, &hdr[8..24])?;
    let key = Key::try_from(k.as_slice()).map_err(|_| anyhow!("key"))?;
    let nonce = Nonce::try_from(&hdr[24..36]).map_err(|_| anyhow!("nonce"))?;
    let seed = Zeroizing::new(
        ChaCha20Poly1305::new(&key)
            .decrypt(&nonce, Payload { msg: ct, aad: hdr })
            .map_err(|_| {
                anyhow!(tr!(
                    "wrong key password or corrupted key file",
                    "неверный пароль ключа или файл ключа повреждён"
                ))
            })?,
    );
    let arr: Zeroizing<[u8; SEED_LEN]> = Zeroizing::new(seed[..].try_into()?);
    SigningBundle::from_seed(&arr)
}

/// Создаёт `PREFIX.spub` и `PREFIX.skey`; возвращает пути и ID ключа.
pub fn keygen_files(prefix: &Path, password: &str, force: bool) -> Result<(PathBuf, PathBuf, String)> {
    if password.chars().count() < 8 {
        bail!(tr!(
            "the key password must be at least 8 characters",
            "пароль ключа должен быть не короче 8 символов"
        ));
    }
    let (sec, kb) = keygen(password)?;
    let pub_path = prefix.with_extension("spub");
    let key_path = prefix.with_extension("skey");
    crate::pq::write_file(&pub_path, kb.public.encode().as_bytes(), false, force)?;
    crate::pq::write_file(&key_path, &sec, true, force)?;
    Ok((pub_path, key_path, kb.public.id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_tamper() {
        let (file, kb) = keygen("password-1").unwrap();
        let sk = load_secret(&file, "password-1").unwrap();
        assert_eq!(sk.public.id(), kb.public.id());
        let sig = sk.sign(b"hello").unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        let pk = SignPublic::decode(&kb.public.encode()).unwrap();
        assert!(pk.verify(b"hello", &sig));
        assert!(!pk.verify(b"hellO", &sig));
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!pk.verify(b"hello", &bad));
        assert!(!pk.verify(b"hello", &sig[..100]));
        let (_, other) = keygen("password-2").unwrap();
        assert!(!other.public.verify(b"hello", &sig));
    }

    #[test]
    fn secret_file_is_authenticated() {
        let (mut file, _) = keygen("password-1").unwrap();
        assert!(load_secret(&file, "wrong-pass").is_err());
        file[10] ^= 1;
        assert!(load_secret(&file, "password-1").is_err());
    }

    #[test]
    fn deterministic_keys_from_seed() {
        let a = SigningBundle::from_seed(&[7u8; 32]).unwrap();
        let b = SigningBundle::from_seed(&[7u8; 32]).unwrap();
        assert_eq!(a.public.as_bytes(), b.public.as_bytes());
    }
}
