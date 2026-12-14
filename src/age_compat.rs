// zlock — совместимость с форматом age (https://age-encryption.org/v1)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Собственная компактная реализация без тяжёлой библиотеки `age` (она тянула ~100 зависимостей и конфликтовала с ML-KEM).
// Поддерживается то, чем пользуются чаще всего: получатели X25519 (`age1…`, `AGE-SECRET-KEY-1…`) и пароль (scrypt).
// Файлы, созданные здесь, открываются обычным `age`/`rage`, и наоборот (проверено на `age` в тестах и вручную).
//
// Формат: заголовок `age-encryption.org/v1` + «станzas» + `--- MAC`, затем nonce(16) и поток чанков по 64 КиБ ChaCha20-Poly1305.
// zlock упаковывает папки как tar.gz и шифрует их age; при распаковке расшифровывает во временный файл (0600), всегда удаляемый.

use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MAGIC_LINE: &str = "age-encryption.org/v1";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// Предел scrypt при расшифровке (как в age): защита от файлов, заставляющих тратить гигабайты памяти.
pub const MAX_LOG_N: u8 = 22;
pub const DEFAULT_LOG_N: u8 = 18;

type HmacSha256 = Hmac<Sha256>;

// ---------- base64 (RFC 4648, без «=») ----------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_enc(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if c.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if c.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

fn b64_dec(s: &str) -> Result<Vec<u8>> {
    let bad = || anyhow!(tr!("invalid base64 in age header", "неверный base64 в заголовке age"));
    if s.len() % 4 == 1 {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for ch in s.bytes() {
        let v = B64.iter().position(|&b| b == ch).ok_or_else(bad)? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // «лишние» биты должны быть нулевыми (канонический вид)
    if acc != 0 {
        return Err(bad());
    }
    Ok(out)
}

// ---------- bech32 (BIP-173, без ограничения длины) ----------

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for &v in values {
        let b = chk >> 25;
        chk = (chk & 0x1ff_ffff) << 5 ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|b| b & 31));
    v
}

fn to_5bit(data: &[u8]) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &b in data {
        acc = acc << 8 | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push((acc >> bits) as u8 & 31);
        }
    }
    if bits > 0 {
        out.push((acc << (5 - bits)) as u8 & 31);
    }
    out
}

fn from_5bit(data: &[u8]) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &v in data {
        acc = acc << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 5 && acc == 0).then_some(out)
}

fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let d = to_5bit(data);
    let mut v = hrp_expand(hrp);
    v.extend_from_slice(&d);
    v.extend_from_slice(&[0; 6]);
    let m = polymod(&v) ^ 1;
    let mut s = format!("{hrp}1");
    for x in d {
        s.push(CHARSET[x as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((m >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

fn bech32_decode(s: &str) -> Result<(String, Vec<u8>)> {
    let bad = || anyhow!(tr!("invalid age key", "неверный ключ age"));
    if s.chars().any(|c| c.is_ascii_uppercase()) && s.chars().any(|c| c.is_ascii_lowercase()) {
        return Err(bad());
    }
    let s = s.to_ascii_lowercase();
    let pos = s.rfind('1').ok_or_else(bad)?;
    let (hrp, rest) = (&s[..pos], &s[pos + 1..]);
    if hrp.is_empty() || rest.len() < 6 {
        return Err(bad());
    }
    let vals: Vec<u8> = rest
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    let mut v = hrp_expand(hrp);
    v.extend_from_slice(&vals);
    if polymod(&v) != 1 {
        return Err(bad());
    }
    let data = from_5bit(&vals[..vals.len() - 6]).ok_or_else(bad)?;
    Ok((hrp.to_string(), data))
}

// ---------- ключи ----------

/// Создаёт пару: (секретный ключ `AGE-SECRET-KEY-1…`, получатель `age1…`).
pub fn keygen() -> (Zeroizing<String>, String) {
    let mut b = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut b[..]);
    let sk = StaticSecret::from(*b);
    let pk = PublicKey::from(&sk);
    (
        Zeroizing::new(bech32_encode("age-secret-key-", &b[..]).to_ascii_uppercase()),
        bech32_encode("age", pk.as_bytes()),
    )
}

pub fn parse_recipient(s: &str) -> Result<[u8; 32]> {
    let (hrp, d) = bech32_decode(s.trim())?;
    if hrp != "age" {
        bail!(tr!(
            "not an age public key (age1…)",
            "это не публичный ключ age (age1…)"
        ));
    }
    d.try_into().map_err(|_| {
        anyhow!(tr!(
            "invalid age public key length",
            "неверная длина публичного ключа age"
        ))
    })
}

/// Читает секретный ключ из текста файла идентичности (строки с `#` пропускаются).
pub fn parse_identity(text: &str) -> Result<Zeroizing<[u8; 32]>> {
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hrp, d) = bech32_decode(line)?;
        if hrp != "age-secret-key-" {
            bail!(tr!(
                "not an age secret key (AGE-SECRET-KEY-1…)",
                "это не секретный ключ age (AGE-SECRET-KEY-1…)"
            ));
        }
        let a: [u8; 32] = d.try_into().map_err(|_| {
            anyhow!(tr!(
                "invalid age secret key length",
                "неверная длина секретного ключа age"
            ))
        })?;
        return Ok(Zeroizing::new(a));
    }
    bail!(tr!(
        "no age secret key found in the file",
        "в файле нет секретного ключа age"
    ));
}

/// Публичный ключ (`age1…`) для секретного.
pub fn recipient_of(sk: &[u8; 32]) -> String {
    bech32_encode("age", PublicKey::from(&StaticSecret::from(*sk)).as_bytes())
}

/// Для кого шифровать.
pub enum Target {
    /// Публичные ключи X25519.
    Keys(Vec<[u8; 32]>),
    /// Пароль (scrypt) с заданным log2(N).
    Passphrase(Zeroizing<String>, u8),
}

/// Чем расшифровывать.
pub enum Opener {
    Identity(Zeroizing<[u8; 32]>),
    Passphrase(Zeroizing<String>),
}

// ---------- примитивы age ----------

fn hkdf(ikm: &[u8], salt: &[u8], info: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut ex = HmacSha256::new_from_slice(salt).map_err(|_| anyhow!("hkdf"))?;
    ex.update(ikm);
    let prk = ex.finalize().into_bytes();
    let mut ep = HmacSha256::new_from_slice(&prk).map_err(|_| anyhow!("hkdf"))?;
    ep.update(info.as_bytes());
    ep.update(&[1]);
    let okm = ep.finalize().into_bytes();
    let mut o = Zeroizing::new([0u8; 32]);
    o.copy_from_slice(&okm[..32]);
    Ok(o)
}

fn aead(key: &[u8; 32]) -> Result<ChaCha20Poly1305> {
    Ok(ChaCha20Poly1305::new(
        &Key::try_from(&key[..]).map_err(|_| anyhow!("key"))?,
    ))
}

fn nonce12(counter: u64, last: bool) -> Result<Nonce> {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = last as u8;
    Nonce::try_from(&n[..]).map_err(|_| anyhow!("nonce"))
}

fn wrap(key: &[u8; 32], file_key: &[u8; 16]) -> Result<Vec<u8>> {
    aead(key)?
        .encrypt(&nonce12(0, false)?, &file_key[..])
        .map_err(|_| anyhow!(tr!("encryption failed", "ошибка шифрования")))
}

fn unwrap_key(key: &[u8; 32], body: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
    let pt = aead(key).ok()?.decrypt(&nonce12(0, false).ok()?, body).ok()?;
    Some(Zeroizing::new(pt.try_into().ok()?))
}

fn x25519_wrap_key(shared: &[u8; 32], eph: &[u8; 32], rcpt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    if shared.iter().all(|&b| b == 0) {
        bail!(tr!(
            "invalid age key (low-order point)",
            "неверный ключ age (точка малого порядка)"
        ));
    }
    hkdf(shared, &[&eph[..], &rcpt[..]].concat(), "age-encryption.org/v1/X25519")
}

fn scrypt_key(pass: &str, salt16: &[u8], log_n: u8) -> Result<Zeroizing<[u8; 32]>> {
    if log_n == 0 || log_n > MAX_LOG_N {
        bail!(tr!(
            "age passphrase work factor is out of range (1..22)",
            "параметр сложности пароля age вне допустимого диапазона (1..22)"
        ));
    }
    let params = scrypt::Params::new(log_n, 8, 1).map_err(|_| anyhow!("scrypt params"))?;
    let mut o = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(
        pass.as_bytes(),
        &[&b"age-encryption.org/v1/scrypt"[..], salt16].concat(),
        &params,
        &mut o[..],
    )
    .map_err(|_| anyhow!("scrypt"))?;
    Ok(o)
}

fn push_stanza(h: &mut String, args: &str, body: &[u8]) {
    h.push_str("-> ");
    h.push_str(args);
    h.push('\n');
    let b = b64_enc(body);
    let mut rest = b.as_str();
    while rest.len() >= 64 {
        h.push_str(&rest[..64]);
        h.push('\n');
        rest = &rest[64..];
    }
    h.push_str(rest);
    h.push('\n');
}

// ---------- шифрование ----------

/// Шифрует `input` в `output` в формате age.
pub fn encrypt_stream(input: &mut impl Read, output: &mut impl Write, target: &Target) -> Result<()> {
    let mut file_key = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(&mut file_key[..]);
    let mut header = format!("{MAGIC_LINE}\n");
    match target {
        Target::Keys(keys) => {
            if keys.is_empty() {
                bail!(tr!("no recipients", "нет получателей"));
            }
            for r in keys {
                let mut eph = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut eph[..]);
                let es = StaticSecret::from(*eph);
                let ep = *PublicKey::from(&es).as_bytes();
                let shared = es.diffie_hellman(&PublicKey::from(*r));
                let k = x25519_wrap_key(shared.as_bytes(), &ep, r)?;
                push_stanza(&mut header, &format!("X25519 {}", b64_enc(&ep)), &wrap(&k, &file_key)?);
            }
        }
        Target::Passphrase(p, log_n) => {
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let k = scrypt_key(p, &salt, *log_n)?;
            push_stanza(
                &mut header,
                &format!("scrypt {} {log_n}", b64_enc(&salt)),
                &wrap(&k, &file_key)?,
            );
        }
    }
    header.push_str("---");
    let mac_key = hkdf(&file_key[..], &[], "header")?;
    let mut mac = HmacSha256::new_from_slice(&mac_key[..]).map_err(|_| anyhow!("mac"))?;
    mac.update(header.as_bytes());
    output.write_all(header.as_bytes())?;
    output.write_all(format!(" {}\n", b64_enc(&mac.finalize().into_bytes())).as_bytes())?;

    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    output.write_all(&nonce)?;
    let pk = hkdf(&file_key[..], &nonce, "payload")?;
    let c = aead(&pk)?;
    let mut cur = vec![0u8; CHUNK];
    let mut nxt = vec![0u8; CHUNK];
    let mut cur_len = read_full(input, &mut cur)?;
    let mut ctr = 0u64;
    loop {
        let nxt_len = if cur_len == CHUNK {
            read_full(input, &mut nxt)?
        } else {
            0
        };
        let last = nxt_len == 0;
        let ct = c
            .encrypt(&nonce12(ctr, last)?, &cur[..cur_len])
            .map_err(|_| anyhow!(tr!("encryption failed", "ошибка шифрования")))?;
        output.write_all(&ct)?;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut nxt);
        cur_len = nxt_len;
        ctr += 1;
    }
    Ok(())
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let k = r.read(&mut buf[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(n)
}

// ---------- расшифровка ----------

struct Stanza {
    args: Vec<String>,
    body: Vec<u8>,
}

/// Читает заголовок; возвращает станзы, байты заголовка до `---` включительно и MAC.
fn read_header(r: &mut impl Read) -> Result<(Vec<Stanza>, Vec<u8>, Vec<u8>)> {
    let bad = || {
        anyhow!(tr!(
            "this is not an age file or its header is corrupted",
            "это не файл age или заголовок повреждён"
        ))
    };
    let mut raw = Vec::new();
    let mut line = |raw: &mut Vec<u8>| -> Result<String> {
        let mut l = Vec::new();
        let mut b = [0u8; 1];
        loop {
            if r.read(&mut b)? == 0 {
                return Err(bad());
            }
            raw.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
            l.push(b[0]);
            if l.len() > 4096 {
                return Err(bad());
            }
        }
        String::from_utf8(l).map_err(|_| bad())
    };
    if line(&mut raw)? != MAGIC_LINE {
        return Err(bad());
    }
    let mut stanzas = Vec::new();
    loop {
        let l = line(&mut raw)?;
        if let Some(mac) = l.strip_prefix("--- ") {
            let mut upto = raw.clone();
            upto.truncate(raw.len() - mac.len() - 2); // оставляем «---»
            return Ok((stanzas, upto, b64_dec(mac)?));
        }
        let Some(args) = l.strip_prefix("-> ") else {
            return Err(bad());
        };
        let args: Vec<String> = args.split(' ').map(String::from).collect();
        let mut body = String::new();
        loop {
            let b = line(&mut raw)?;
            let done = b.len() < 64;
            body.push_str(&b);
            if done {
                break;
            }
            if body.len() > 1 << 16 {
                return Err(bad());
            }
        }
        stanzas.push(Stanza {
            args,
            body: b64_dec(&body)?,
        });
        if stanzas.len() > 64 {
            return Err(bad());
        }
    }
}

/// Расшифровывает age-поток. Возвращает ошибку без частичной проверки: данные пишутся в `output` по мере проверки чанков,
/// поэтому вызывающий обязан отбросить результат при ошибке (zlock пишет во временный файл).
pub fn decrypt_stream(input: &mut impl Read, output: &mut impl Write, opener: &Opener) -> Result<()> {
    let (stanzas, hdr, mac) = read_header(input)?;
    let wrong = || {
        anyhow!(tr!(
            "wrong key or passphrase, or the file is corrupted",
            "неверный ключ или пароль, либо файл повреждён"
        ))
    };
    let mut found: Option<Zeroizing<[u8; 16]>> = None;
    match opener {
        Opener::Identity(sk) => {
            let secret = StaticSecret::from(**sk);
            let me = *PublicKey::from(&secret).as_bytes();
            for s in stanzas
                .iter()
                .filter(|s| s.args.first().map(String::as_str) == Some("X25519"))
            {
                if s.args.len() != 2 || s.body.len() != 32 {
                    continue;
                }
                let Ok(ep) = b64_dec(&s.args[1]) else { continue };
                let Ok(ep): Result<[u8; 32], _> = ep.try_into() else {
                    continue;
                };
                let shared = secret.diffie_hellman(&PublicKey::from(ep));
                let Ok(k) = x25519_wrap_key(shared.as_bytes(), &ep, &me) else {
                    continue;
                };
                if let Some(fk) = unwrap_key(&k, &s.body) {
                    found = Some(fk);
                    break;
                }
            }
        }
        Opener::Passphrase(p) => {
            for s in stanzas
                .iter()
                .filter(|s| s.args.first().map(String::as_str) == Some("scrypt"))
            {
                if s.args.len() != 3 || s.body.len() != 32 {
                    continue;
                }
                let Ok(salt) = b64_dec(&s.args[1]) else { continue };
                let Ok(log_n) = s.args[2].parse::<u8>() else { continue };
                if salt.len() != 16 || log_n > MAX_LOG_N {
                    bail!(tr!(
                        "the age file asks for an excessive scrypt work factor",
                        "файл age требует чрезмерной сложности scrypt"
                    ));
                }
                if let Some(fk) = unwrap_key(&*scrypt_key(p, &salt, log_n)?, &s.body) {
                    found = Some(fk);
                    break;
                }
            }
        }
    }
    let file_key = found.ok_or_else(wrong)?;
    let mac_key = hkdf(&file_key[..], &[], "header")?;
    let mut m = HmacSha256::new_from_slice(&mac_key[..]).map_err(|_| anyhow!("mac"))?;
    m.update(&hdr);
    m.verify_slice(&mac)
        .map_err(|_| anyhow!(tr!("the age header MAC is invalid", "MAC заголовка age неверен")))?;

    let mut nonce = [0u8; 16];
    input
        .read_exact(&mut nonce)
        .map_err(|_| anyhow!(tr!("the age file is truncated", "файл age усечён")))?;
    let c = aead(&*hkdf(&file_key[..], &nonce, "payload")?)?;
    let mut cur = vec![0u8; CHUNK + TAG];
    let mut nxt = vec![0u8; CHUNK + TAG];
    let mut cur_len = read_full(input, &mut cur)?;
    let mut ctr = 0u64;
    loop {
        let nxt_len = if cur_len == CHUNK + TAG {
            read_full(input, &mut nxt)?
        } else {
            0
        };
        let last = nxt_len == 0;
        if cur_len < TAG || (last && cur_len == TAG && ctr > 0) {
            // пустой чанк допустим только как единственный
            bail!(tr!(
                "the age file is truncated or corrupted",
                "файл age усечён или повреждён"
            ));
        }
        let pt = c.decrypt(&nonce12(ctr, last)?, &cur[..cur_len]).map_err(|_| {
            anyhow!(tr!(
                "the age file is truncated or corrupted",
                "файл age усечён или повреждён"
            ))
        })?;
        output.write_all(&pt)?;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut nxt);
        cur_len = nxt_len;
        ctr += 1;
    }
    Ok(())
}

// ---------- файлы и архивы ----------

pub fn is_age(path: &Path) -> Result<bool> {
    let mut h = [0u8; MAGIC_LINE.len() + 1];
    Ok(File::open(path)?.read_exact(&mut h).is_ok() && h.starts_with(MAGIC_LINE.as_bytes()) && h[h.len() - 1] == b'\n')
}

/// Удаляет файл при выходе из области видимости.
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn private_new(path: &Path) -> Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
        .with_context(|| tr!("could not create {}", "не удалось создать {}", path.display()))
}

fn tmp_name(near: &Path, tag: &str) -> PathBuf {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    near.with_file_name(format!(".zlock-{tag}-{}.tmp", hex::encode(b)))
}

/// Имя результата: всегда оканчивается на `.age`.
pub fn output_path(p: &Path) -> PathBuf {
    if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("age")) {
        p.to_path_buf()
    } else {
        let mut s = p.as_os_str().to_owned();
        s.push(".tar.gz.age");
        PathBuf::from(s)
    }
}

/// Упаковывает файлы и папки в tar.gz и шифрует в формате age.
pub fn pack(inputs: &[PathBuf], output: &Path, target: &Target, force: bool) -> Result<PathBuf> {
    let out = output_path(output);
    if out.exists() && !force {
        bail!(tr!(
            "{} already exists (allow overwriting)",
            "{} уже существует (разрешите перезапись)",
            out.display()
        ));
    }
    let tar = Temp(tmp_name(&out, "tar"));
    drop(private_new(&tar.0)?);
    // pack_standard создаёт файл сам: освобождаем имя
    fs::remove_file(&tar.0)?;
    crate::formats::pack_standard(crate::formats::Format::TarGz, inputs, &tar.0, None)?;
    let part = Temp(tmp_name(&out, "age"));
    {
        let mut w = BufWriter::new(private_new(&part.0)?);
        encrypt_stream(&mut BufReader::new(File::open(&tar.0)?), &mut w, target)?;
        w.into_inner().map_err(|e| anyhow!(e.to_string()))?.sync_all()?;
    }
    if force && out.exists() {
        fs::remove_file(&out)?;
    }
    fs::rename(&part.0, &out)?;
    std::mem::forget(part); // файл уже переименован
    Ok(out)
}

/// Расшифровывает архив age (tar.* внутри) и распаковывает его безопасным путём zlock.
pub fn unpack(archive: &Path, dest: &Path, opener: &Opener) -> Result<()> {
    let tmp = Temp(tmp_name(archive, "dec"));
    {
        let mut w = BufWriter::new(private_new(&tmp.0)?);
        decrypt_stream(&mut BufReader::new(File::open(archive)?), &mut w, opener)?;
        w.into_inner().map_err(|e| anyhow!(e.to_string()))?.sync_all()?;
    }
    match crate::formats::sniff(&tmp.0)? {
        Some(f) => crate::formats::unpack_foreign(&tmp.0, f, dest, None),
        None => bail!(tr!(
            "the decrypted age file is not a tar archive (use the age tool to read other content)",
            "расшифрованный файл age — не tar-архив (для другого содержимого используйте утилиту age)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zlock-age-{tag}-{}", OsRng.next_u64()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn enc(data: &[u8], t: &Target) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt_stream(&mut Cursor::new(data), &mut out, t).unwrap();
        out
    }

    fn dec(ct: &[u8], o: &Opener) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        decrypt_stream(&mut Cursor::new(ct), &mut out, o).map(|_| out)
    }

    #[test]
    fn base64_and_bech32_roundtrip() {
        for n in 0..40usize {
            let d: Vec<u8> = (0..n).map(|i| (i * 31 + 7) as u8).collect();
            assert_eq!(b64_dec(&b64_enc(&d)).unwrap(), d);
        }
        assert_eq!(b64_enc(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64_enc(b"fo"), "Zm8");
        let (sk, pk) = keygen();
        assert!(pk.starts_with("age1") && sk.starts_with("AGE-SECRET-KEY-1"));
        let id = parse_identity(&sk).unwrap();
        assert_eq!(recipient_of(&id), pk);
        assert_eq!(
            parse_recipient(&pk).unwrap(),
            *PublicKey::from(&StaticSecret::from(*id)).as_bytes()
        );
        // опечатка ловится контрольной суммой, смешанный регистр отвергается
        let mut bad = pk.clone();
        bad.replace_range(10..11, if &pk[10..11] == "q" { "p" } else { "q" });
        assert!(parse_recipient(&bad).is_err());
        assert!(parse_recipient(&format!("A{}", &pk[1..])).is_err());
    }

    #[test]
    fn stream_sizes_around_chunk_boundaries() {
        let (sk, pk) = keygen();
        let t = Target::Keys(vec![parse_recipient(&pk).unwrap()]);
        let o = Opener::Identity(parse_identity(&sk).unwrap());
        for n in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5] {
            let mut data = vec![0u8; n];
            OsRng.fill_bytes(&mut data);
            assert_eq!(dec(&enc(&data, &t), &o).unwrap(), data, "n={n}");
        }
    }

    #[test]
    fn wrong_key_passphrase_and_tampering() {
        let (sk, pk) = keygen();
        let (sk2, _) = keygen();
        let t = Target::Keys(vec![parse_recipient(&pk).unwrap()]);
        let data = vec![7u8; 3 * CHUNK + 10];
        let ct = enc(&data, &t);
        assert!(dec(&ct, &Opener::Identity(parse_identity(&sk2).unwrap())).is_err());
        let o = Opener::Identity(parse_identity(&sk).unwrap());
        assert!(dec(&ct, &o).is_ok());
        // порча в заголовке, в середине, усечение на границе чанка, дописывание
        for pos in [30usize, ct.len() / 2, ct.len() - 3] {
            let mut b = ct.clone();
            b[pos] ^= 1;
            assert!(dec(&b, &o).is_err(), "pos {pos}");
        }
        assert!(dec(&ct[..ct.len() - 1], &o).is_err());
        let cut = ct.len() - (data.len() % CHUNK + TAG);
        assert!(dec(&ct[..cut], &o).is_err(), "усечение по границе чанка");
        let mut longer = ct.clone();
        longer.extend_from_slice(b"x");
        assert!(dec(&longer, &o).is_err());
        // пароль (малая сложность для скорости теста)
        let tp = Target::Passphrase(Zeroizing::new("correct horse".into()), 10);
        let cp = enc(b"secret", &tp);
        assert_eq!(
            dec(&cp, &Opener::Passphrase(Zeroizing::new("correct horse".into()))).unwrap(),
            b"secret"
        );
        assert!(dec(&cp, &Opener::Passphrase(Zeroizing::new("wrong".into()))).is_err());
    }

    #[test]
    fn excessive_scrypt_is_refused() {
        let tp = Target::Passphrase(Zeroizing::new("p".into()), 10);
        let mut ct = enc(b"x", &tp);
        // подменяем log_n=10 на 30 прямо в тексте заголовка
        let s = String::from_utf8_lossy(&ct[..80]).to_string();
        let at = s.find(" 10\n").unwrap();
        ct.splice(at + 1..at + 3, *b"30");
        assert!(dec(&ct, &Opener::Passphrase(Zeroizing::new("p".into()))).is_err());
    }

    #[test]
    fn pack_and_unpack_folder() {
        let d = tmp("pack");
        let src = d.join("data");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), "hello age").unwrap();
        fs::write(src.join("sub/b.bin"), vec![9u8; 200_000]).unwrap();
        let (sk, pk) = keygen();
        let out = pack(
            std::slice::from_ref(&src),
            &d.join("x"),
            &Target::Keys(vec![parse_recipient(&pk).unwrap()]),
            false,
        )
        .unwrap();
        assert!(out.to_string_lossy().ends_with(".tar.gz.age") && is_age(&out).unwrap());
        assert!(pack(
            std::slice::from_ref(&src),
            &d.join("x"),
            &Target::Keys(vec![parse_recipient(&pk).unwrap()]),
            false
        )
        .is_err());
        let bad = Opener::Identity(parse_identity(&keygen().0).unwrap());
        assert!(unpack(&out, &d.join("bad"), &bad).is_err() && !d.join("bad").exists());
        unpack(&out, &d.join("o"), &Opener::Identity(parse_identity(&sk).unwrap())).unwrap();
        assert_eq!(fs::read_to_string(d.join("o/data/a.txt")).unwrap(), "hello age");
        assert_eq!(fs::read(d.join("o/data/sub/b.bin")).unwrap().len(), 200_000);
        // временных файлов не осталось
        assert!(fs::read_dir(&d)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".zlock-")));
    }

    /// Взаимная проверка с настоящим `age`, если он установлен.
    #[test]
    fn interoperates_with_real_age_binary() {
        use std::process::{Command, Stdio};
        let have = |n: &str| Command::new(n).arg("--version").output().is_ok();
        if !have("age") || !have("age-keygen") {
            eprintln!("age не установлен — пропуск");
            return;
        }
        let d = tmp("interop");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 13 % 251) as u8).collect();
        fs::write(d.join("plain"), &data).unwrap();
        // 1. настоящий age → мы
        let id_file = d.join("id.txt");
        let kg = Command::new("age-keygen").arg("-o").arg(&id_file).output().unwrap();
        let pk = String::from_utf8_lossy(&kg.stderr)
            .replace("Public key: ", "")
            .trim()
            .to_string();
        assert!(pk.starts_with("age1"), "{pk}");
        let st = Command::new("age")
            .args(["-r", &pk, "-o"])
            .arg(d.join("by_age.age"))
            .arg(d.join("plain"))
            .status()
            .unwrap();
        assert!(st.success());
        let id = parse_identity(&fs::read_to_string(&id_file).unwrap()).unwrap();
        let got = dec(&fs::read(d.join("by_age.age")).unwrap(), &Opener::Identity(id)).unwrap();
        assert_eq!(got, data, "мы не открыли файл настоящего age");
        // 2. мы → настоящий age
        let ours = enc(&data, &Target::Keys(vec![parse_recipient(&pk).unwrap()]));
        fs::write(d.join("by_us.age"), &ours).unwrap();
        let out = Command::new("age")
            .args(["-d", "-i"])
            .arg(&id_file)
            .arg(d.join("by_us.age"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "age не открыл наш файл: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, data);
    }
}
