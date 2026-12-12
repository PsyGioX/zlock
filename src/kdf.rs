// zlock — факторы защиты и вывод ключа (Argon2id)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT

use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub struct Factors {
    pub hw: bool,
    pub phrase: bool,
    pub password: bool,
    pub pq: bool,
}

impl Factors {
    pub fn any(&self) -> bool {
        self.hw || self.phrase || self.password || self.pq
    }

    pub fn to_tag(self) -> String {
        let mut v = Vec::new();
        if self.hw {
            v.push("hw");
        }
        if self.phrase {
            v.push("phrase");
        }
        if self.password {
            v.push("password");
        }
        if self.pq {
            v.push("pq");
        }
        v.join(",")
    }

    pub fn parse(s: &str) -> Result<Self> {
        let mut f = Factors::default();
        for t in s.split(',') {
            let slot = match t {
                "hw" => &mut f.hw,
                "phrase" => &mut f.phrase,
                "password" => &mut f.password,
                "pq" => &mut f.pq,
                other => bail!(tr!(
                    "unknown factor in header: {other:?}",
                    "неизвестный фактор в заголовке: {other:?}"
                )),
            };
            if *slot {
                bail!(tr!("factor {t} is listed twice", "фактор {t} указан дважды"));
            }
            *slot = true;
        }
        if !f.any() {
            bail!(tr!("the header has no factors", "в заголовке нет факторов"));
        }
        Ok(f)
    }
}

/// Параметры Argon2id. Хранятся в заголовке (крипто-гибкость),
/// но принимаются только в разумных пределах (защита от DoS через заголовок).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl KdfParams {
    pub fn encode(&self) -> String {
        format!("{},{},{}", self.m_kib, self.t, self.p)
    }

    pub fn parse(s: &str) -> Result<Self> {
        let v = s.split(',').map(str::parse).collect::<Result<Vec<u32>, _>>()?;
        let [m_kib, t, p] = v[..] else {
            bail!(tr!(
                "invalid Argon2 parameter format",
                "неверный формат параметров Argon2"
            ))
        };
        if !(19 * 1024..=1024 * 1024).contains(&m_kib) || !(1..=10).contains(&t) || !(1..=8).contains(&p) {
            bail!(tr!(
                "Argon2 parameters are out of range",
                "параметры Argon2 вне допустимых пределов"
            ));
        }
        Ok(Self { m_kib, t, p })
    }

    pub fn argon2(&self) -> Result<Argon2<'static>> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|e| anyhow!("argon2: {e}"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Секреты затираются в памяти при освобождении (zeroize).
#[derive(Default)]
pub struct Secrets {
    pub hw: Option<Zeroizing<String>>,
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub pq: Option<Zeroizing<[u8; 32]>>,
}

/// Фраза: NFKC + нижний регистр + единичные пробелы (одинаково на Windows/Linux/macOS).
pub fn normalize_phrase(s: &str) -> Zeroizing<String> {
    let nfkc = Zeroizing::new(s.nfkc().collect::<String>());
    Zeroizing::new(
        nfkc.split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Пароль: только NFC, чтобы «й» из разных раскладок/ОС давал одинаковые байты.
pub fn normalize_password(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.nfc().collect())
}

/// Собирает секреты из уже полученных строк (CLI и GUI вводят их по-разному).
/// `strict` — проверки стойкости при СОЗДАНИИ архива (при открытии не нужны).
pub fn build_secrets(
    f: Factors,
    strict: bool,
    hwid_override: Option<&str>,
    phrase: Option<&str>,
    password: Option<&str>,
) -> Result<Secrets> {
    let mut s = Secrets::default();
    if f.hw {
        s.hw = Some(Zeroizing::new(match hwid_override {
            Some(h) => {
                let h = h.trim().to_lowercase();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!(tr!(
                        "HWID: expected 64 hex characters (output of `zlock hwid`)",
                        "HWID: ожидается 64 hex-символа (вывод `zlock hwid`)"
                    ));
                }
                h
            }
            None => crate::hwid::hwid()?,
        }));
    }
    if f.phrase {
        let p = normalize_phrase(phrase.context(tr!("the secret phrase is missing", "не задана секретная фраза"))?);
        if p.is_empty() || (strict && p.split(' ').count() < 4) {
            bail!(tr!(
                "the phrase must have at least 4 words",
                "фраза должна содержать минимум 4 слова"
            ));
        }
        s.phrase = Some(p);
    }
    if f.password {
        let p = normalize_password(password.context(tr!("the password is missing", "не задан пароль"))?);
        if p.is_empty() || (strict && p.chars().count() < 8) {
            bail!(tr!(
                "the password must be at least 8 characters",
                "пароль должен быть не короче 8 символов"
            ));
        }
        s.password = Some(p);
    }
    Ok(s)
}

fn push(m: &mut Vec<u8>, tag: &str, v: &[u8]) {
    m.extend_from_slice(&(tag.len() as u32).to_le_bytes());
    m.extend_from_slice(tag.as_bytes());
    m.extend_from_slice(&(v.len() as u64).to_le_bytes());
    m.extend_from_slice(v);
}

/// Ключ архива = Argon2id(заголовок ‖ факторы ‖ общий секрет PQ-KEM, соль).
/// Заголовок входит в материал ключа, поэтому любая его подмена ломает расшифровку.
pub fn derive_key(header: &str, s: &Secrets, salt: &[u8], k: KdfParams) -> Result<Zeroizing<String>> {
    let mut m = Zeroizing::new(Vec::with_capacity(16 * 1024));
    push(&mut m, "zlock-v2", crate::WATERMARK.as_bytes());
    push(&mut m, "hdr", header.as_bytes());
    if let Some(v) = &s.hw {
        push(&mut m, "hw", v.as_bytes());
    }
    if let Some(v) = &s.phrase {
        push(&mut m, "phrase", v.as_bytes());
    }
    if let Some(v) = &s.password {
        push(&mut m, "password", v.as_bytes());
    }
    if let Some(v) = &s.pq {
        push(&mut m, "pq", &v[..]);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    k.argon2()?
        .hash_password_into(&m, salt, &mut out[..])
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(Zeroizing::new(hex::encode(&out[..])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(p: &str) -> Secrets {
        Secrets {
            password: Some(Zeroizing::new(p.into())),
            ..Default::default()
        }
    }

    #[test]
    fn factors_roundtrip_and_rejects_garbage() {
        let f = Factors {
            hw: true,
            pq: true,
            ..Default::default()
        };
        assert_eq!(Factors::parse(&f.to_tag()).unwrap(), f);
        assert!(Factors::parse("hw,hw").is_err());
        assert!(Factors::parse("").is_err());
        assert!(Factors::parse("root").is_err());
    }

    #[test]
    fn kdf_params_bounds() {
        assert!(KdfParams::parse("65536,3,1").is_ok());
        assert!(KdfParams::parse("4294967295,3,1").is_err());
        assert!(KdfParams::parse("65536,3").is_err());
    }

    #[test]
    fn key_bound_to_header_and_secret() {
        let k = KdfParams {
            m_kib: 19 * 1024,
            t: 1,
            p: 1,
        };
        let salt = [7u8; 16];
        let a = derive_key("H1", &pw("password1"), &salt, k).unwrap();
        assert_eq!(*a, *derive_key("H1", &pw("password1"), &salt, k).unwrap());
        assert_ne!(*a, *derive_key("H2", &pw("password1"), &salt, k).unwrap());
        assert_ne!(*a, *derive_key("H1", &pw("password2"), &salt, k).unwrap());
    }

    #[test]
    fn phrase_normalization() {
        assert_eq!(*normalize_phrase("  Красный   КОТ\tест рыбу "), "красный кот ест рыбу");
        // «й» как один символ и как «и» + кратка
        assert_eq!(*normalize_password("\u{439}"), *normalize_password("\u{438}\u{306}"));
    }
}
