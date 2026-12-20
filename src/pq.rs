// zlock — гибридный постквантовый KEM: ML-KEM-768 (FIPS 203) + X25519
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Секрет архива защищён, пока стоек ХОТЯ БЫ ОДИН из алгоритмов:
// ML-KEM-768 — от квантового компьютера, X25519 — на случай слабости
// молодого ML-KEM или его реализации. Комбайнер в духе X-Wing.

use crate::osrng::OsRng;
use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768, B32};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::kdf::KdfParams;

type Ek = <MlKem768 as KemCore>::EncapsulationKey;
type Dk = <MlKem768 as KemCore>::DecapsulationKey;

pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const CAPSULE_LEN: usize = 32 + MLKEM_CT_LEN;
const PUB_PREFIX: &str = "zlock-pub1:";
const SEC_MAGIC: &[u8; 8] = b"ZLKSEC1\0";
const SEC_HDR_LEN: usize = 8 + 16 + 12;
const SEED_LEN: usize = 96; // d(32) ‖ z(32) для ML-KEM, 32 для X25519

pub struct PublicKeyBundle {
    x: PublicKey,
    ek: Ek,
    raw: Vec<u8>,
}

impl PublicKeyBundle {
    /// Короткий отпечаток ключа (первые 8 байт SHA-256).
    pub fn id(&self) -> String {
        hex::encode(&Sha256::digest(&self.raw)[..8])
    }

    pub fn encode(&self) -> String {
        format!(
            "{PUB_PREFIX}{}\n# zlock ML-KEM-768+X25519 · GitHub.com/PsyGioX\n",
            hex::encode(&self.raw)
        )
    }

    pub fn decode(s: &str) -> Result<Self> {
        let line = s.lines().next().unwrap_or_default().trim();
        let h = line
            .strip_prefix(PUB_PREFIX)
            .context(tr!("not a zlock public key", "это не публичный ключ zlock"))?;
        let raw = hex::decode(h).context(tr!("the key is corrupted", "ключ повреждён"))?;
        if raw.len() != 32 + MLKEM_EK_LEN {
            bail!(tr!("invalid public key length", "неверная длина публичного ключа"));
        }
        let x: [u8; 32] = raw[..32].try_into()?;
        let enc = Encoded::<Ek>::try_from(&raw[32..])
            .map_err(|_| anyhow!(tr!("the ML-KEM key is corrupted", "ML-KEM ключ повреждён")))?;
        let ek = Ek::from_bytes(&enc);
        // FIPS 203, 7.2: проверка модуля — повторное кодирование должно дать те же байты.
        if ek.as_bytes().as_slice() != &raw[32..] {
            bail!(tr!(
                "the ML-KEM key failed the modulus check (FIPS 203)",
                "ML-KEM ключ не прошёл проверку модуля (FIPS 203)"
            ));
        }
        Ok(Self {
            x: PublicKey::from(x),
            ek,
            raw,
        })
    }
}

pub struct SecretKeyBundle {
    x: StaticSecret,
    dk: Dk,
    pub public: PublicKeyBundle,
}

fn from_seed(seed: &[u8; SEED_LEN]) -> Result<SecretKeyBundle> {
    let d = B32::try_from(&seed[0..32]).map_err(|_| anyhow!("seed"))?;
    let z = B32::try_from(&seed[32..64]).map_err(|_| anyhow!("seed"))?;
    let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
    let xb: [u8; 32] = seed[64..96].try_into()?;
    let x = StaticSecret::from(xb);
    let xp = PublicKey::from(&x);
    let mut raw = xp.as_bytes().to_vec();
    raw.extend_from_slice(ek.as_bytes().as_slice());
    Ok(SecretKeyBundle {
        x,
        dk,
        public: PublicKeyBundle { x: xp, ek, raw },
    })
}

pub(crate) fn wrap_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    KdfParams::default()
        .argon2()?
        .hash_password_into(password.as_bytes(), salt, &mut k[..])
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(k)
}

/// Генерирует пару ключей. Секретный файл: MAGIC ‖ salt ‖ nonce ‖ ChaCha20-Poly1305(seed),
/// ключ шифрования — Argon2id(пароль), заголовок файла аутентифицирован как AAD.
pub fn keygen(password: &str) -> Result<(Vec<u8>, SecretKeyBundle)> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    OsRng.fill_bytes(&mut seed[..]);
    let kb = from_seed(&seed)?;
    let mut hdr = SEC_MAGIC.to_vec();
    let mut rnd = [0u8; 28];
    OsRng.fill_bytes(&mut rnd);
    hdr.extend_from_slice(&rnd);
    let k = wrap_key(password, &hdr[8..24])?;
    let key = Key::try_from(k.as_slice())
        .map_err(|_| anyhow!(tr!("invalid encryption key length", "неверная длина ключа шифрования")))?;
    let nonce =
        Nonce::try_from(&hdr[24..36]).map_err(|_| anyhow!(tr!("invalid nonce length", "неверная длина nonce")))?;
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

pub fn load_secret(file: &[u8], password: &str) -> Result<SecretKeyBundle> {
    if file.len() != SEC_HDR_LEN + SEED_LEN + 16 || !file.starts_with(SEC_MAGIC) {
        bail!(tr!("not a zlock secret key", "это не секретный ключ zlock"));
    }
    let (hdr, ct) = file.split_at(SEC_HDR_LEN);
    let k = wrap_key(password, &hdr[8..24])?;
    let key = Key::try_from(k.as_slice())
        .map_err(|_| anyhow!(tr!("invalid encryption key length", "неверная длина ключа шифрования")))?;
    let nonce =
        Nonce::try_from(&hdr[24..36]).map_err(|_| anyhow!(tr!("invalid nonce length", "неверная длина nonce")))?;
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
    from_seed(&arr)
}

pub fn write_file(path: &Path, data: &[u8], private: bool, force: bool) -> Result<()> {
    let mut o = OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private; // в Windows права наследуются от папки (см. docs/SECURITY_AUDIT.md)
    let mut f = o.open(path).with_context(|| {
        tr!(
            "could not create {} (does it already exist?)",
            "не удалось создать {} (уже существует?)",
            path.display()
        )
    })?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Создаёт `PREFIX.pub` и `PREFIX.key`; возвращает пути и ID ключа.
pub fn keygen_files(prefix: &Path, password: &str, force: bool) -> Result<(PathBuf, PathBuf, String)> {
    if password.chars().count() < 8 {
        bail!(tr!(
            "the key password must be at least 8 characters",
            "пароль ключа должен быть не короче 8 символов"
        ));
    }
    let (sec, kb) = keygen(password)?;
    let pub_path = prefix.with_extension("pub");
    let key_path = prefix.with_extension("key");
    write_file(&pub_path, kb.public.encode().as_bytes(), false, force)?;
    write_file(&key_path, &sec, true, force)?;
    Ok((pub_path, key_path, kb.public.id()))
}

fn combine(mlkem_ss: &[u8], x_ss: &[u8], capsule: &[u8], recipient_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"zlock-hybrid-kem-v1/ML-KEM-768+X25519");
    h.update(mlkem_ss);
    h.update(x_ss);
    h.update(capsule);
    h.update(recipient_x);
    Zeroizing::new(h.finalize().into())
}

/// Возвращает (капсула = эфемерный X25519 ‖ шифртекст ML-KEM, общий секрет).
pub fn encapsulate(pk: &PublicKeyBundle) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut eph_bytes[..]);
    let eph = StaticSecret::from(*eph_bytes);
    let eph_pub = PublicKey::from(&eph);
    let x_ss = eph.diffie_hellman(&pk.x);
    if !x_ss.was_contributory() {
        bail!(tr!(
            "X25519: the recipient key has a small order",
            "X25519: ключ получателя имеет малый порядок"
        ));
    }
    // ml-kem 0.2 принимает rand_core 0.6, а у нас rand 0.10: случайность подаём сами (фича `deterministic`).
    let mut m = B32::default();
    OsRng.fill_bytes(&mut m[..]);
    let (ct, m_ss) = pk
        .ek
        .encapsulate_deterministic(&m)
        .map_err(|_| anyhow!(tr!("ML-KEM: encapsulation failed", "ML-KEM: ошибка инкапсуляции")))?;
    let mut capsule = eph_pub.as_bytes().to_vec();
    capsule.extend_from_slice(ct.as_slice());
    let ss = combine(m_ss.as_slice(), x_ss.as_bytes(), &capsule, pk.x.as_bytes());
    Ok((capsule, ss))
}

pub fn decapsulate(sk: &SecretKeyBundle, capsule: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if capsule.len() != CAPSULE_LEN {
        bail!(tr!("the key capsule is corrupted", "капсула ключа повреждена"));
    }
    let eph: [u8; 32] = capsule[..32].try_into()?;
    let x_ss = sk.x.diffie_hellman(&PublicKey::from(eph));
    if !x_ss.was_contributory() {
        bail!(tr!(
            "X25519: the capsule contains a small-order point",
            "X25519: капсула содержит точку малого порядка"
        ));
    }
    let ct = Ciphertext::<MlKem768>::try_from(&capsule[32..])
        .map_err(|_| anyhow!(tr!("the capsule is corrupted", "капсула повреждена")))?;
    // ML-KEM использует неявный отказ: при подмене вернётся псевдослучайный секрет,
    // и расшифровка архива просто не пройдёт.
    let m_ss = sk
        .dk
        .decapsulate(&ct)
        .map_err(|_| anyhow!(tr!("ML-KEM: decapsulation failed", "ML-KEM: ошибка декапсуляции")))?;
    Ok(combine(
        m_ss.as_slice(),
        x_ss.as_bytes(),
        capsule,
        sk.public.x.as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip_and_wrong_key() {
        let (file, kb) = keygen("correct horse").unwrap();
        let pk = PublicKeyBundle::decode(&kb.public.encode()).unwrap();
        assert_eq!(pk.id(), kb.public.id());
        let (cap, ss) = encapsulate(&pk).unwrap();
        let sk = load_secret(&file, "correct horse").unwrap();
        assert_eq!(*decapsulate(&sk, &cap).unwrap(), *ss);

        let (_, other) = keygen("other pass").unwrap();
        assert_ne!(*decapsulate(&other, &cap).unwrap(), *ss);

        let mut bad = cap.clone();
        bad[100] ^= 1;
        assert_ne!(*decapsulate(&sk, &bad).unwrap(), *ss);
    }

    #[test]
    fn secret_key_file_is_authenticated() {
        let (mut file, _) = keygen("password!").unwrap();
        assert!(load_secret(&file, "wrong").is_err());
        file[10] ^= 1; // соль входит в AAD
        assert!(load_secret(&file, "password!").is_err());
    }

    #[test]
    fn rejects_non_canonical_mlkem_key() {
        let (_, kb) = keygen("password!").unwrap();
        let mut raw = kb.public.raw.clone();
        raw[32] = 0xff; // коэффициент ≥ q
        raw[33] |= 0x0f;
        assert!(PublicKeyBundle::decode(&format!("{PUB_PREFIX}{}", hex::encode(raw))).is_err());
    }
}
