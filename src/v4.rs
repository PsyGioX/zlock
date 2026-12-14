// zlock — формат ZLOCK4: сегменты с произвольным доступом, zstd, несколько получателей,
// подпись отправителя ML-DSA-65, пороговые факторы (Шамир), заполнение размера и «невидимый» режим
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Раскладка файла:
//   [заголовок]  — открытый (магия «ZLK4») или, в режиме stealth, `salt ‖ AEAD(заголовок)` без единого узнаваемого байта
//   [сегменты]   — запись = маска_длины u32 ‖ XChaCha20-Poly1305(zstd-или-сырые данные до 4 МиБ); номер сегмента — часть nonce
//   [заполнение] — необязательные записи со случайным содержимым (размер округляется по схеме Padmé)
//   [индекс]     — запись: файлы (имя, размер, SHA-256), таблица сегментов, подпись ML-DSA (если есть)
//   [концовка]   — 32 байта: AEAD(смещение и длина индекса)
//
// Ключи. Для каждого архива случайный ключ файла K. Его «оборачивают» слоты в заголовке:
//   режим 1 (все факторы сразу) — Argon2id(пароль ‖ фраза ‖ файл-ключ ‖ HWID);
//   режим 2 (получатели)         — гибрид ML-KEM-768 + X25519 для каждого получателя (+ факторы, если заданы: «И»);
//   режим 3 (порог k из n)       — K делится по Шамиру, каждая доля шифруется ключом одного фактора.
// Из K выводятся независимые ключи данных, масок длины и концовки. Хеш заголовка входит в AAD каждой записи,
// поэтому любое изменение заголовка, перестановка, вставка, удаление или усечение записей отвергаются.
//
// Подпись покрывает хеш заголовка и индекс (в нём SHA-256 каждого файла), поэтому даже получатель, знающий K,
// не может подделать содержимое от имени отправителя.

use crate::archive::{collect, ensure_no_symlinks, safe_rel};
use crate::kdf::{self, Factors, KdfParams};
use crate::{pq, shamir, sign, tr};
use anyhow::{anyhow, bail, Context, Result};
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"ZLK4";
const VER: u8 = 1;
/// Размер сегмента по умолчанию: 2^22 = 4 МиБ.
pub const DEFAULT_SEG_LOG: u8 = 22;
const MIN_SEG_LOG: u8 = 12;
const MAX_SEG_LOG: u8 = 26;
const MAX_NAME: usize = 8192;
const MAX_INDEX: u64 = 256 * 1024 * 1024;
const FOOTER_PT: usize = 16;
const FOOTER_LEN: usize = FOOTER_PT + 16;
const STEALTH_HDR: usize = 512;
const REC_OVERHEAD: u64 = 4 + 16;

const FLAG_ZSTD: u8 = 1;
const FLAG_PAD: u8 = 2;
const FLAG_SIGNED: u8 = 4;
const FLAG_STEALTH: u8 = 8;

const MODE_ALL: u8 = 1;
const MODE_RCPT: u8 = 2;
const MODE_THRESH: u8 = 3;

const K_SEG: u8 = 1;
const K_PAD: u8 = 2;
const K_IDX: u8 = 3;
const K_FOOT: u8 = 4;

// идентификаторы факторов (номер бита в маске = id - 1)
const F_HW: u8 = 1;
const F_PHRASE: u8 = 2;
const F_PASSWORD: u8 = 3;
const F_KEYFILE: u8 = 4;

const SLOT_ALL: u8 = 1;
const SLOT_RCPT: u8 = 2;
const SLOT_SHARE: u8 = 3;

// ---------- примитивы ----------

fn h256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn cipher(k: &[u8; 32]) -> Result<XChaCha20Poly1305> {
    let key = Key::try_from(&k[..]).map_err(|_| anyhow!("key"))?;
    Ok(XChaCha20Poly1305::new(&key))
}

fn seal(k: &[u8; 32], nonce: &[u8; 24], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let n = XNonce::try_from(&nonce[..]).map_err(|_| anyhow!("nonce"))?;
    cipher(k)?
        .encrypt(&n, Payload { msg, aad })
        .map_err(|_| anyhow!(tr!("encryption failed", "ошибка шифрования")))
}

fn open(k: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let n = XNonce::try_from(&nonce[..]).map_err(|_| anyhow!("nonce"))?;
    cipher(k)?.decrypt(&n, Payload { msg: ct, aad }).map_err(|_| {
        anyhow!(tr!(
            "decryption or authentication failed",
            "ошибка расшифровки или аутентификации"
        ))
    })
}

fn rnd<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn sub_key(k: &[u8; 32], label: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(h256(&[b"zlock4-key", label.as_bytes(), k]))
}

fn rec_nonce(kind: u8, ctr: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[0] = kind;
    n[16..].copy_from_slice(&ctr.to_le_bytes());
    n
}

fn rec_aad(hh: &[u8; 32], kind: u8, ctr: u64) -> Vec<u8> {
    [&hh[..], &[kind][..], &ctr.to_le_bytes()[..]].concat()
}

fn len_mask(k_len: &[u8; 32], kind: u8, ctr: u64) -> u32 {
    let d = h256(&[b"zlock4-len", k_len, &[kind], &ctr.to_le_bytes()]);
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}

/// Padmé: округление длины вверх так, что утекает O(log log n) бит о размере.
fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64;
    let s = 64 - (e).leading_zeros() as u64;
    let last = e.saturating_sub(s);
    let mask = (1u64 << last) - 1;
    (l + mask) & !mask
}

/// Разбивает `bytes` на записи заполнения (каждая — 20 байт накладных + данные ≤ 1 МиБ); сумма точно равна `bytes`.
fn split_pad(mut bytes: u64) -> Vec<u64> {
    const MAXP: u64 = 1 << 20;
    let mut out = Vec::new();
    while bytes > 0 {
        if bytes < REC_OVERHEAD {
            // хвост слишком мал для записи: добавляем его к предыдущей
            match out.last_mut() {
                Some(last) => *last += bytes,
                None => out.push(0), // невозможно: вызывающий гарантирует bytes >= REC_OVERHEAD
            }
            break;
        }
        let data = (bytes - REC_OVERHEAD).min(MAXP);
        out.push(data);
        bytes -= data + REC_OVERHEAD;
    }
    out
}

// ---------- факторы ----------

#[derive(Default)]
pub struct FactorSecrets {
    pub hw: Option<Zeroizing<String>>,
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub keyfile: Option<Zeroizing<[u8; 32]>>,
}

/// SHA-256 содержимого файла-ключа (любой файл: флешка, картинка…), с доменной меткой.
/// Внешний источник секрета: `--keyfile "cmd:ПРОГРАММА арг1 арг2"`. Программа запускается БЕЗ оболочки
/// (аргументы делятся по пробелам), её stdout (до 1 МиБ, код выхода 0) хешируется как содержимое файла-ключа.
/// Так секрет можно получать из любой внешней утилиты.
fn keycmd_digest(spec: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut parts = spec.split_whitespace();
    let prog = parts
        .next()
        .ok_or_else(|| anyhow!(tr!("empty key command", "пустая команда ключа")))?;
    let out = std::process::Command::new(prog)
        .args(parts)
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .output()
        .with_context(|| tr!("could not run {}", "не удалось запустить {}", prog))?;
    if !out.status.success() {
        bail!(tr!(
            "the key command failed ({})",
            "команда ключа завершилась с ошибкой ({})",
            out.status
        ));
    }
    let data = Zeroizing::new(out.stdout);
    if data.is_empty() || data.len() > (1 << 20) {
        bail!(tr!(
            "the key command must print 1 byte..1 MiB",
            "команда ключа должна вывести от 1 байта до 1 МиБ"
        ));
    }
    let mut h = Sha256::new();
    h.update(b"zlock4-keyfile");
    h.update(&data[..]);
    Ok(Zeroizing::new(h.finalize().into()))
}

pub fn keyfile_digest(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(spec) = path.to_str().and_then(|s| s.strip_prefix("cmd:")) {
        return keycmd_digest(spec);
    }
    let mut f = File::open(path).with_context(|| tr!("could not read {}", "не прочитан {}", path.display()))?;
    let mut h = Sha256::new();
    h.update(b"zlock4-keyfile");
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    if n == 0 {
        bail!(tr!("the key file is empty", "файл-ключ пуст"));
    }
    Ok(Zeroizing::new(h.finalize().into()))
}

impl FactorSecrets {
    fn has(&self, id: u8) -> bool {
        match id {
            F_HW => self.hw.is_some(),
            F_PHRASE => self.phrase.is_some(),
            F_PASSWORD => self.password.is_some(),
            F_KEYFILE => self.keyfile.is_some(),
            _ => false,
        }
    }

    fn mask(&self) -> u8 {
        (1..=4u8).filter(|&i| self.has(i)).fold(0, |m, i| m | 1 << (i - 1))
    }

    fn part(&self, id: u8) -> Option<(&'static str, Vec<u8>)> {
        match id {
            F_HW => self.hw.as_ref().map(|v| ("hw", v.as_bytes().to_vec())),
            F_PHRASE => self.phrase.as_ref().map(|v| ("phrase", v.as_bytes().to_vec())),
            F_PASSWORD => self.password.as_ref().map(|v| ("password", v.as_bytes().to_vec())),
            F_KEYFILE => self.keyfile.as_ref().map(|v| ("keyfile", v[..].to_vec())),
            _ => None,
        }
    }
}

fn factor_name(id: u8) -> &'static str {
    match id {
        F_HW => "hw",
        F_PHRASE => "phrase",
        F_PASSWORD => "password",
        _ => "keyfile",
    }
}

fn mask_names(mask: u8) -> String {
    (1..=4u8)
        .filter(|i| mask & (1 << (i - 1)) != 0)
        .map(factor_name)
        .collect::<Vec<_>>()
        .join(",")
}

fn push(m: &mut Vec<u8>, tag: &str, v: &[u8]) {
    m.extend_from_slice(&(tag.len() as u32).to_le_bytes());
    m.extend_from_slice(tag.as_bytes());
    m.extend_from_slice(&(v.len() as u64).to_le_bytes());
    m.extend_from_slice(v);
}

/// Argon2id по выбранным факторам; `label` разделяет назначения (все факторы / доля порога).
fn factor_key(
    s: &FactorSecrets,
    ids: &[u8],
    salt: &[u8; 32],
    kdf: KdfParams,
    label: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut m = Zeroizing::new(Vec::with_capacity(512));
    push(&mut m, "zlock-v4", crate::WATERMARK.as_bytes());
    push(&mut m, "label", label.as_bytes());
    for &id in ids {
        let (tag, v) = s
            .part(id)
            .with_context(|| tr!("factor {} is missing", "не задан фактор {}", factor_name(id)))?;
        let v = Zeroizing::new(v);
        push(&mut m, tag, &v);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let a: Argon2<'static> = kdf.argon2()?;
    a.hash_password_into(&m, salt, &mut out[..])
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

fn ids_of(mask: u8) -> Vec<u8> {
    (1..=4u8).filter(|i| mask & (1 << (i - 1)) != 0).collect()
}

// ---------- заголовок ----------

enum Slot {
    All {
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    Rcpt {
        rid: [u8; 8],
        capsule: Vec<u8>,
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    Share {
        fid: u8,
        x: u8,
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
}

struct Hdr {
    flags: u8,
    mode: u8,
    kdf: KdfParams,
    seg_log: u8,
    salt: [u8; 32],
    fmask: u8,
    k: u8,
    kcheck: [u8; 16],
    slots: Vec<Slot>,
}

const WRAP_CT: usize = 32 + 16;

impl Hdr {
    fn fixed(&self, len: u16, nslots: u16) -> Vec<u8> {
        let mut b = Vec::with_capacity(96);
        b.extend_from_slice(MAGIC);
        b.push(VER);
        b.extend_from_slice(&len.to_be_bytes());
        b.push(self.flags);
        b.push(self.mode);
        b.extend_from_slice(&self.kdf.m_kib.to_be_bytes());
        b.push(self.kdf.t as u8);
        b.push(self.kdf.p as u8);
        b.push(self.seg_log);
        b.extend_from_slice(&self.salt);
        b.push(self.fmask);
        b.push(self.k);
        b.extend_from_slice(&self.kcheck);
        b.extend_from_slice(&nslots.to_be_bytes());
        b
    }

    /// Часть заголовка до слотов (длина = 0): входит в AAD обёрток, чтобы они не зависели от самих слотов.
    fn prefix(&self) -> Vec<u8> {
        self.fixed(0, self.slots.len() as u16)
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for s in &self.slots {
            match s {
                Slot::All { nonce, ct } => {
                    body.push(SLOT_ALL);
                    body.extend_from_slice(nonce);
                    body.extend_from_slice(ct);
                }
                Slot::Rcpt {
                    rid,
                    capsule,
                    nonce,
                    ct,
                } => {
                    body.push(SLOT_RCPT);
                    body.extend_from_slice(rid);
                    body.extend_from_slice(capsule);
                    body.extend_from_slice(nonce);
                    body.extend_from_slice(ct);
                }
                Slot::Share { fid, x, nonce, ct } => {
                    body.push(SLOT_SHARE);
                    body.push(*fid);
                    body.push(*x);
                    body.extend_from_slice(nonce);
                    body.extend_from_slice(ct);
                }
            }
        }
        let fixed_len = self.fixed(0, 0).len();
        let total = fixed_len + body.len();
        let total16: u16 = total
            .try_into()
            .map_err(|_| anyhow!(tr!("too many recipients", "слишком много получателей")))?;
        let mut b = self.fixed(total16, self.slots.len() as u16);
        b.extend_from_slice(&body);
        Ok(b)
    }

    /// Разбирает заголовок из начала `b`; возвращает его и длину. Любые отклонения — ошибка.
    fn parse(b: &[u8]) -> Result<(Hdr, usize)> {
        let bad = || {
            anyhow!(tr!(
                "not a ZLOCK4 archive or its header is corrupted",
                "это не архив ZLOCK4 или заголовок повреждён"
            ))
        };
        let mut c = Cur { b, p: 0 };
        if c.take(4).ok_or_else(bad)? != MAGIC || c.u8().ok_or_else(bad)? != VER {
            return Err(bad());
        }
        let total = c.u16().ok_or_else(bad)? as usize;
        if total > b.len() || total < 70 {
            return Err(bad());
        }
        let flags = c.u8().ok_or_else(bad)?;
        let mode = c.u8().ok_or_else(bad)?;
        let m = c.u32().ok_or_else(bad)?;
        let t = c.u8().ok_or_else(bad)? as u32;
        let p = c.u8().ok_or_else(bad)? as u32;
        let kdf = KdfParams::parse(&format!("{m},{t},{p}"))?;
        let seg_log = c.u8().ok_or_else(bad)?;
        if !(MIN_SEG_LOG..=MAX_SEG_LOG).contains(&seg_log) || !(MODE_ALL..=MODE_THRESH).contains(&mode) {
            return Err(bad());
        }
        let salt: [u8; 32] = c.take(32).ok_or_else(bad)?.try_into()?;
        let fmask = c.u8().ok_or_else(bad)?;
        let k = c.u8().ok_or_else(bad)?;
        let kcheck: [u8; 16] = c.take(16).ok_or_else(bad)?.try_into()?;
        let n = c.u16().ok_or_else(bad)? as usize;
        if n == 0 || n > 255 || fmask > 0x0f {
            return Err(bad());
        }
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            let s = match c.u8().ok_or_else(bad)? {
                SLOT_ALL => Slot::All {
                    nonce: c.take(24).ok_or_else(bad)?.try_into()?,
                    ct: c.take(WRAP_CT).ok_or_else(bad)?.to_vec(),
                },
                SLOT_RCPT => Slot::Rcpt {
                    rid: c.take(8).ok_or_else(bad)?.try_into()?,
                    capsule: c.take(pq::CAPSULE_LEN).ok_or_else(bad)?.to_vec(),
                    nonce: c.take(24).ok_or_else(bad)?.try_into()?,
                    ct: c.take(WRAP_CT).ok_or_else(bad)?.to_vec(),
                },
                SLOT_SHARE => Slot::Share {
                    fid: c.u8().ok_or_else(bad)?,
                    x: c.u8().ok_or_else(bad)?,
                    nonce: c.take(24).ok_or_else(bad)?.try_into()?,
                    ct: c.take(WRAP_CT).ok_or_else(bad)?.to_vec(),
                },
                _ => return Err(bad()),
            };
            slots.push(s);
        }
        if c.p != total {
            return Err(bad());
        }
        // согласованность режима и слотов
        let ok = match mode {
            MODE_ALL => n == 1 && matches!(slots[0], Slot::All { .. }) && fmask != 0,
            MODE_RCPT => slots.iter().all(|s| matches!(s, Slot::Rcpt { .. })),
            _ => {
                k >= 2
                    && k as usize <= n
                    && slots
                        .iter()
                        .all(|s| matches!(s, Slot::Share { fid, x, .. } if (1..=4).contains(fid) && *x != 0))
            }
        };
        if !ok {
            return Err(bad());
        }
        Ok((
            Hdr {
                flags,
                mode,
                kdf,
                seg_log,
                salt,
                fmask,
                k,
                kcheck,
                slots,
            },
            total,
        ))
    }
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|s| u64::from_be_bytes(s.try_into().unwrap_or([0; 8])))
    }
}

fn kcheck_of(k: &[u8; 32]) -> [u8; 16] {
    let d = h256(&[b"zlock4-check", k]);
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

fn wrap_aad(prefix: &[u8], ty: u8, idx: u8) -> Vec<u8> {
    [prefix, &[ty, idx][..]].concat()
}

fn rcpt_wrap_key(ss: &[u8; 32], fk: Option<&[u8; 32]>) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(h256(&[b"zlock4-rcpt", ss, fk.map_or(&[][..], |k| &k[..])]))
}

// ---------- параметры упаковки ----------

pub struct PackOpts4 {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    pub force: bool,
    pub secrets: FactorSecrets,
    /// Публичные ключи получателей (.pub). Пусто — режим «все факторы».
    pub recipients: Vec<PathBuf>,
    /// Порог k из n факторов (n — число заданных факторов).
    pub threshold: Option<u8>,
    /// Ключ подписи (.skey) и пароль к нему.
    pub sign: Option<(PathBuf, Zeroizing<String>)>,
    /// Уровень zstd (1..=19); `None` — без сжатия.
    pub compress: Option<i32>,
    /// Округлять размер файла (Padmé).
    pub pad: bool,
    /// Файл без магии и узнаваемой структуры; только режим «все факторы».
    pub stealth: bool,
    pub allow_weak: bool,
    /// log2 размера сегмента (по умолчанию 22 = 4 МиБ).
    pub seg_log: u8,
}

impl Default for PackOpts4 {
    fn default() -> Self {
        Self {
            inputs: Vec::new(),
            output: PathBuf::new(),
            force: false,
            secrets: FactorSecrets::default(),
            recipients: Vec::new(),
            threshold: None,
            sign: None,
            compress: Some(3),
            pad: false,
            stealth: false,
            allow_weak: false,
            seg_log: DEFAULT_SEG_LOG,
        }
    }
}

/// Расширение архива ZLOCK4 (то же `.zlock`: тип определяется по содержимому, а не по имени).
pub fn output_path(p: &Path) -> PathBuf {
    crate::archive::archive_path(p)
}

pub fn pack(o: PackOpts4) -> Result<PathBuf> {
    let output = output_path(&o.output);
    if output.exists() && !o.force {
        bail!(tr!(
            "{} already exists (allow overwriting)",
            "{} уже существует (разрешите перезапись)",
            output.display()
        ));
    }
    if !(MIN_SEG_LOG..=MAX_SEG_LOG).contains(&o.seg_log) {
        bail!(tr!("invalid segment size", "неверный размер сегмента"));
    }
    if let Some(l) = o.compress {
        if !(1..=19).contains(&l) {
            bail!(tr!("zstd level must be 1..19", "уровень zstd должен быть от 1 до 19"));
        }
    }
    let fmask = o.secrets.mask();
    let n_f = fmask.count_ones() as u8;
    let mode = if !o.recipients.is_empty() {
        MODE_RCPT
    } else if o.threshold.is_some() {
        MODE_THRESH
    } else {
        MODE_ALL
    };
    if o.threshold.is_some() && !o.recipients.is_empty() {
        bail!(tr!(
            "a threshold cannot be combined with recipient keys",
            "порог нельзя сочетать с ключами получателей"
        ));
    }
    if mode != MODE_RCPT && n_f == 0 {
        bail!(tr!(
            "choose a factor: password, phrase, key file, hardware or recipient key",
            "укажите фактор: пароль, фразу, файл-ключ, железо или ключ получателя"
        ));
    }
    if mode == MODE_ALL && fmask == 1 << (F_HW - 1) && !o.allow_weak {
        bail!(tr!(
            "hardware binding alone is weak: any local user can read the HWID. Add another factor (or explicitly allow weak protection)",
            "одиночная привязка к железу — слабая защита: HWID доступен любому локальному пользователю. Добавьте другой фактор (либо явно разрешите слабую защиту)"
        ));
    }
    if o.stealth && mode != MODE_ALL {
        bail!(tr!(
            "stealth mode works only with the all-factors mode (no recipients, no threshold)",
            "режим stealth работает только в режиме «все факторы» (без получателей и порога)"
        ));
    }
    if let Some(k) = o.threshold {
        if n_f < 3 || k < 2 || k >= n_f {
            bail!(tr!(
                "threshold: provide at least 3 factors and 2 <= k < n",
                "порог: задайте не менее 3 факторов и 2 <= k < n"
            ));
        }
    }

    let recipients: Vec<pq::PublicKeyBundle> = o
        .recipients
        .iter()
        .map(|p| {
            fs::read_to_string(p)
                .with_context(|| tr!("could not read {}", "не прочитан {}", p.display()))
                .and_then(|s| pq::PublicKeyBundle::decode(&s))
        })
        .collect::<Result<_>>()?;
    {
        let mut ids = HashSet::new();
        for r in &recipients {
            if !ids.insert(r.id()) {
                bail!(tr!("a recipient key is listed twice", "ключ получателя указан дважды"));
            }
        }
    }
    let signer = match &o.sign {
        Some((p, pw)) => Some(sign::load_secret(
            &fs::read(p).with_context(|| tr!("could not read {}", "не прочитан {}", p.display()))?,
            pw,
        )?),
        None => None,
    };

    let kdf = KdfParams::default();
    let salt: [u8; 32] = rnd();
    let kfile = Zeroizing::new(rnd::<32>());
    let mut flags = 0u8;
    if o.compress.is_some() {
        flags |= FLAG_ZSTD;
    }
    if o.pad {
        flags |= FLAG_PAD;
    }
    if signer.is_some() {
        flags |= FLAG_SIGNED;
    }
    if o.stealth {
        flags |= FLAG_STEALTH;
    }
    let mut hdr = Hdr {
        flags,
        mode,
        kdf,
        seg_log: o.seg_log,
        salt,
        fmask,
        k: o.threshold.unwrap_or(0),
        kcheck: kcheck_of(&kfile),
        slots: Vec::new(),
    };
    // слоты: placeholder-слоты нужны, чтобы prefix() знал их число
    let n_slots = match mode {
        MODE_ALL => 1,
        MODE_RCPT => recipients.len(),
        _ => n_f as usize,
    };
    if n_slots == 0 || n_slots > 255 {
        bail!(tr!("invalid number of key slots", "неверное число слотов ключа"));
    }
    hdr.slots = (0..n_slots)
        .map(|_| Slot::All {
            nonce: [0; 24],
            ct: Vec::new(),
        })
        .collect();
    let prefix = hdr.prefix();
    let mut slots = Vec::with_capacity(n_slots);
    match mode {
        MODE_ALL => {
            let fk = factor_key(&o.secrets, &ids_of(fmask), &salt, kdf, "all")?;
            let nonce: [u8; 24] = rnd();
            let ct = seal(&fk, &nonce, &wrap_aad(&prefix, SLOT_ALL, 0), &kfile[..])?;
            slots.push(Slot::All { nonce, ct });
        }
        MODE_RCPT => {
            let fk = if fmask != 0 {
                Some(factor_key(&o.secrets, &ids_of(fmask), &salt, kdf, "rcpt")?)
            } else {
                None
            };
            for (i, pk) in recipients.iter().enumerate() {
                let (capsule, ss) = pq::encapsulate(pk)?;
                let wk = rcpt_wrap_key(&ss, fk.as_deref());
                let nonce: [u8; 24] = rnd();
                let ct = seal(&wk, &nonce, &wrap_aad(&prefix, SLOT_RCPT, i as u8), &kfile[..])?;
                let rid: [u8; 8] = hex::decode(pk.id())?.try_into().map_err(|_| anyhow!("rid"))?;
                slots.push(Slot::Rcpt {
                    rid,
                    capsule,
                    nonce,
                    ct,
                });
            }
        }
        _ => {
            let k = o.threshold.unwrap_or(2);
            let shares = shamir::split(&kfile[..], k, n_f)?;
            for (i, (id, sh)) in ids_of(fmask).into_iter().zip(shares).enumerate() {
                let fk = factor_key(&o.secrets, &[id], &salt, kdf, "share")?;
                let nonce: [u8; 24] = rnd();
                let ct = seal(&fk, &nonce, &wrap_aad(&prefix, SLOT_SHARE, i as u8), &sh.y)?;
                slots.push(Slot::Share {
                    fid: id,
                    x: sh.x,
                    nonce,
                    ct,
                });
            }
        }
    }
    hdr.slots = slots;
    let hdr_bytes = hdr.encode()?;
    let hh = h256(&[&hdr_bytes]);
    let k_data = sub_key(&kfile, "data");
    let k_len = sub_key(&kfile, "len");
    let k_foot = sub_key(&kfile, "foot");

    let tmp = output.with_extension("zlock-tmp");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| tr!("could not create {}", "не удалось создать {}", tmp.display()))?;
    let result = (|| -> Result<()> {
        let mut skip = vec![tmp.canonicalize()?];
        if let Ok(p) = output.canonicalize() {
            skip.push(p);
        }
        let files = collect(&o.inputs, &skip)?;
        let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
        let mut pos = 0u64;
        // заголовок
        if o.stealth {
            if hdr_bytes.len() > STEALTH_HDR {
                bail!(tr!(
                    "header is too large for stealth mode",
                    "заголовок слишком велик для режима stealth"
                ));
            }
            let fk = factor_key(&o.secrets, &ids_of(fmask), &salt, kdf, "stealth")?;
            let mut pt = hdr_bytes.clone();
            pt.resize(STEALTH_HDR, 0);
            let nonce = stealth_nonce(&salt);
            let ct = seal(&fk, &nonce, b"zlock4-stealth", &pt)?;
            w.write_all(&salt)?;
            w.write_all(&ct)?;
            pos += 32 + ct.len() as u64;
        } else {
            w.write_all(&hdr_bytes)?;
            pos += hdr_bytes.len() as u64;
        }
        let data_start = pos;

        // сегменты
        let seg_size = 1usize << o.seg_log;
        let mut table: Vec<SegEntry> = Vec::new();
        let mut index_files: Vec<FileEntry> = Vec::new();
        let mut buf: Vec<u8> = Vec::with_capacity(seg_size);
        let mut total: u64 = 0;
        let mut emit = |buf: &mut Vec<u8>, w: &mut std::io::BufWriter<File>, pos: &mut u64| -> Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            let idx = table.len() as u64;
            let plain_len = buf.len() as u32;
            let (body, zstd) = match o.compress {
                Some(l) => {
                    let c = zstd::bulk::compress(buf, l)?;
                    if c.len() < buf.len() {
                        (c, true)
                    } else {
                        (buf.clone(), false)
                    }
                }
                None => (buf.clone(), false),
            };
            let ct = seal(&k_data, &rec_nonce(K_SEG, idx), &rec_aad(&hh, K_SEG, idx), &body)?;
            w.write_all(&(ct.len() as u32 ^ len_mask(&k_len, K_SEG, idx)).to_le_bytes())?;
            w.write_all(&ct)?;
            table.push(SegEntry {
                off: *pos,
                rec_len: 4 + ct.len() as u32,
                plain_len,
                zstd,
            });
            *pos += 4 + ct.len() as u64;
            buf.clear();
            Ok(())
        };
        for (path, name) in &files {
            if name.len() > MAX_NAME {
                bail!(tr!(
                    "file name is too long: {name}",
                    "слишком длинное имя файла: {name}"
                ));
            }
            let mut f = File::open(path)?;
            let size = f.metadata()?.len();
            let mut h = Sha256::new();
            let start = total;
            let mut left = size;
            let mut chunk = vec![0u8; 256 * 1024];
            while left > 0 {
                let room = seg_size - buf.len();
                let want = (left as usize).min(room).min(chunk.len());
                let got = f.read(&mut chunk[..want])?;
                if got == 0 {
                    bail!(tr!(
                        "{name}: the file changed while packing",
                        "{name}: файл изменился во время упаковки"
                    ));
                }
                h.update(&chunk[..got]);
                buf.extend_from_slice(&chunk[..got]);
                left -= got as u64;
                total += got as u64;
                if buf.len() == seg_size {
                    emit(&mut buf, &mut w, &mut pos)?;
                }
            }
            if f.read(&mut [0u8; 1])? != 0 {
                bail!(tr!(
                    "{name}: the file changed while packing",
                    "{name}: файл изменился во время упаковки"
                ));
            }
            index_files.push(FileEntry {
                name: name.clone(),
                size,
                start,
                sha: h.finalize().into(),
            });
        }
        emit(&mut buf, &mut w, &mut pos)?;
        let data_end = pos;

        // индекс (+ подпись)
        let mut body = Vec::new();
        body.push(1u8);
        body.push(o.seg_log);
        body.extend_from_slice(&(index_files.len() as u32).to_be_bytes());
        body.extend_from_slice(&total.to_be_bytes());
        body.extend_from_slice(&(table.len() as u32).to_be_bytes());
        for f in &index_files {
            body.extend_from_slice(&(f.name.len() as u16).to_be_bytes());
            body.extend_from_slice(f.name.as_bytes());
            body.extend_from_slice(&f.size.to_be_bytes());
            body.extend_from_slice(&f.start.to_be_bytes());
            body.extend_from_slice(&f.sha);
        }
        for s in &table {
            body.extend_from_slice(&s.off.to_be_bytes());
            body.extend_from_slice(&s.rec_len.to_be_bytes());
            body.extend_from_slice(&s.plain_len.to_be_bytes());
            body.push(s.zstd as u8);
        }
        let mut plain = body.clone();
        match &signer {
            Some(sk) => {
                let msg = sig_message(&hh, &body);
                let sig = sk.sign(&msg)?;
                plain.push(1);
                plain.extend_from_slice(sk.public.as_bytes());
                plain.extend_from_slice(&sig);
            }
            None => plain.push(0),
        }
        let idx_ct = seal(&k_data, &rec_nonce(K_IDX, 0), &rec_aad(&hh, K_IDX, 0), &plain)?;
        let idx_rec_len = 4 + idx_ct.len() as u64;
        // заполнение
        let base = data_end + idx_rec_len + FOOTER_LEN as u64;
        let mut pad_total = 0u64;
        if o.pad {
            let mut target = padme(base);
            if target > base && target - base < REC_OVERHEAD {
                target = base + REC_OVERHEAD;
            }
            pad_total = target - base;
        }
        let pads = split_pad(pad_total);
        for (j, len) in pads.iter().enumerate() {
            let ctr = j as u64;
            let junk = vec![0u8; *len as usize];
            let ct = seal(&k_data, &rec_nonce(K_PAD, ctr), &rec_aad(&hh, K_PAD, ctr), &junk)?;
            w.write_all(&(ct.len() as u32 ^ len_mask(&k_len, K_PAD, ctr)).to_le_bytes())?;
            w.write_all(&ct)?;
            pos += 4 + ct.len() as u64;
        }
        debug_assert_eq!(pos, data_end + pad_total);
        let index_off = pos;
        w.write_all(&(idx_ct.len() as u32 ^ len_mask(&k_len, K_IDX, 0)).to_le_bytes())?;
        w.write_all(&idx_ct)?;
        // концовка
        let mut fpt = Vec::with_capacity(FOOTER_PT);
        fpt.extend_from_slice(&index_off.to_be_bytes());
        fpt.extend_from_slice(&(idx_rec_len as u32).to_be_bytes());
        fpt.extend_from_slice(b"ZEND");
        let fct = seal(&k_foot, &rec_nonce(K_FOOT, 0), &rec_aad(&hh, K_FOOT, 0), &fpt)?;
        w.write_all(&fct)?;
        let _ = data_start;
        let f = w.into_inner().map_err(|e| anyhow!(e.to_string()))?;
        f.sync_all()?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            fs::rename(&tmp, &output).context(tr!(
                "could not rename the temporary archive",
                "не удалось переименовать временный архив"
            ))?;
            Ok(output)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn stealth_nonce(salt: &[u8; 32]) -> [u8; 24] {
    let d = h256(&[b"zlock4-stealth-nonce", salt]);
    let mut n = [0u8; 24];
    n.copy_from_slice(&d[..24]);
    n
}

fn sig_message(hh: &[u8; 32], index_body: &[u8]) -> Vec<u8> {
    [&b"zlock4-sig"[..], &hh[..], &h256(&[index_body])[..]].concat()
}

struct SegEntry {
    off: u64,
    rec_len: u32,
    plain_len: u32,
    zstd: bool,
}

#[derive(Clone)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    start: u64,
    sha: [u8; 32],
}

// ---------- чтение ----------

#[derive(Default)]
pub struct Creds4 {
    pub secrets: FactorSecrets,
    pub key_path: Option<PathBuf>,
    pub key_password: Option<Zeroizing<String>>,
    /// Публичный ключ подписи (.spub), от которого ожидается архив; без него подпись проверяется, но не «закрепляется».
    pub verify_from: Option<PathBuf>,
    /// Файл без магии (режим stealth): заголовок расшифровывается факторами.
    pub stealth: bool,
}

/// Сведения о подписи архива.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub key_id: String,
    /// `true` — ключ совпал с `--verify-from`; `false` — подпись верна, но ключу отправителя нет доверия.
    pub pinned: bool,
}

/// Краткие сведения из открытого заголовка (без ключей).
#[derive(Debug)]
pub struct Summary {
    pub mode: String,
    pub factors: String,
    pub recipients: Vec<String>,
    pub threshold: Option<(u8, u8)>,
    pub compressed: bool,
    pub padded: bool,
    pub signed: bool,
    pub kdf: KdfParams,
    pub segment_kib: u32,
}

/// Быстрая проверка по первым байтам.
pub fn sniff(path: &Path) -> Result<bool> {
    let mut h = [0u8; 4];
    let mut f = File::open(path)?;
    Ok(f.read_exact(&mut h).is_ok() && &h == MAGIC)
}

pub fn summary(path: &Path) -> Result<Summary> {
    let mut head = Vec::new();
    File::open(path)?.take(70_000).read_to_end(&mut head)?;
    let (h, _) = Hdr::parse(&head)?;
    Ok(Summary {
        mode: match h.mode {
            MODE_ALL => "all-factors".into(),
            MODE_RCPT => "recipients".into(),
            _ => "threshold".into(),
        },
        factors: mask_names(h.fmask),
        recipients: h
            .slots
            .iter()
            .filter_map(|s| match s {
                Slot::Rcpt { rid, .. } => Some(hex::encode(rid)),
                _ => None,
            })
            .collect(),
        threshold: (h.mode == MODE_THRESH).then_some((h.k, h.slots.len() as u8)),
        compressed: h.flags & FLAG_ZSTD != 0,
        padded: h.flags & FLAG_PAD != 0,
        signed: h.flags & FLAG_SIGNED != 0,
        kdf: h.kdf,
        segment_kib: (1u32 << h.seg_log) / 1024,
    })
}

pub struct Archive4 {
    f: File,
    file_len: u64,
    hh: [u8; 32],
    k_data: Zeroizing<[u8; 32]>,
    k_len: Zeroizing<[u8; 32]>,
    data_start: u64,
    index_off: u64,
    seg_log: u8,
    padded: bool,
    files: Vec<FileEntry>,
    segs: Vec<SegEntry>,
    total: u64,
    pub signer: Option<Signer>,
    cache: Option<(usize, Vec<u8>)>,
}

fn unwrap_k(h: &Hdr, c: &Creds4, hdr_prefix: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let finish = |v: Vec<u8>| -> Result<Zeroizing<[u8; 32]>> {
        let k: [u8; 32] = v.try_into().map_err(|_| anyhow!("key"))?;
        if kcheck_of(&k) != h.kcheck {
            bail!(tr!(
                "wrong factors or corrupted header",
                "неверные факторы или заголовок повреждён"
            ));
        }
        Ok(Zeroizing::new(k))
    };
    let have = c.secrets.mask();
    match h.mode {
        MODE_ALL => {
            if have & h.fmask != h.fmask {
                bail!(tr!(
                    "this archive needs: {}",
                    "для этого архива нужны: {}",
                    mask_names(h.fmask & !have)
                ));
            }
            let fk = factor_key(&c.secrets, &ids_of(h.fmask), &h.salt, h.kdf, "all")?;
            let Slot::All { nonce, ct } = &h.slots[0] else {
                bail!(tr!("the header is corrupted", "заголовок повреждён"));
            };
            let v = open(&fk, nonce, &wrap_aad(hdr_prefix, SLOT_ALL, 0), ct).map_err(|_| {
                anyhow!(tr!(
                    "wrong factors or corrupted archive",
                    "неверные факторы или архив повреждён"
                ))
            })?;
            finish(v)
        }
        MODE_RCPT => {
            let kp = c.key_path.as_ref().context(tr!(
                "the archive is encrypted to keys: provide the secret key file",
                "архив зашифрован на ключи — укажите файл секретного ключа"
            ))?;
            let pw = c.key_password.as_ref().context(tr!(
                "secret key password is missing",
                "не задан пароль секретного ключа"
            ))?;
            let sk = pq::load_secret(&fs::read(kp)?, pw)?;
            let my = hex::decode(sk.public.id())?;
            let fk = if h.fmask != 0 {
                if have & h.fmask != h.fmask {
                    bail!(tr!(
                        "this archive also needs: {}",
                        "для этого архива также нужны: {}",
                        mask_names(h.fmask & !have)
                    ));
                }
                Some(factor_key(&c.secrets, &ids_of(h.fmask), &h.salt, h.kdf, "rcpt")?)
            } else {
                None
            };
            for (i, s) in h.slots.iter().enumerate() {
                if let Slot::Rcpt {
                    rid,
                    capsule,
                    nonce,
                    ct,
                } = s
                {
                    if rid[..] == my[..] {
                        let ss = pq::decapsulate(&sk, capsule)?;
                        let wk = rcpt_wrap_key(&ss, fk.as_deref());
                        let v = open(&wk, nonce, &wrap_aad(hdr_prefix, SLOT_RCPT, i as u8), ct).map_err(|_| {
                            anyhow!(tr!(
                                "wrong factors or corrupted archive",
                                "неверные факторы или архив повреждён"
                            ))
                        })?;
                        return finish(v);
                    }
                }
            }
            bail!(tr!(
                "the archive is not encrypted to this key (ID {})",
                "архив не зашифрован на этот ключ (ID {})",
                sk.public.id()
            ));
        }
        _ => {
            let mut shares = Vec::new();
            for (i, s) in h.slots.iter().enumerate() {
                if let Slot::Share { fid, x, nonce, ct } = s {
                    if !c.secrets.has(*fid) {
                        continue;
                    }
                    let fk = factor_key(&c.secrets, &[*fid], &h.salt, h.kdf, "share")?;
                    if let Ok(y) = open(&fk, nonce, &wrap_aad(hdr_prefix, SLOT_SHARE, i as u8), ct) {
                        shares.push(shamir::Share { x: *x, y });
                    }
                }
            }
            if shares.len() < h.k as usize {
                bail!(tr!(
                    "not enough valid factors: need {} of {} ({} accepted)",
                    "недостаточно верных факторов: нужно {} из {} (принято {})",
                    h.k,
                    h.slots.len(),
                    shares.len()
                ));
            }
            let v = shamir::combine(&shares)?;
            finish(v.to_vec())
        }
    }
}

impl Archive4 {
    pub fn open(path: &Path, c: &Creds4) -> Result<Self> {
        let mut f = File::open(path).with_context(|| tr!("could not read {}", "не прочитан {}", path.display()))?;
        let file_len = f.metadata()?.len();
        let (hdr, hdr_bytes, data_start) = if c.stealth {
            let mut salt = [0u8; 32];
            f.read_exact(&mut salt)
                .map_err(|_| anyhow!(tr!("the file is too short", "файл слишком короткий")))?;
            let mut ct = vec![0u8; STEALTH_HDR + 16];
            f.read_exact(&mut ct)
                .map_err(|_| anyhow!(tr!("the file is too short", "файл слишком короткий")))?;
            let mask = c.secrets.mask();
            if mask == 0 {
                bail!(tr!(
                    "stealth archive: provide the factors it was created with",
                    "архив stealth: задайте факторы, с которыми он создан"
                ));
            }
            let fk = factor_key(&c.secrets, &ids_of(mask), &salt, KdfParams::default(), "stealth")?;
            let pt = open(&fk, &stealth_nonce(&salt), b"zlock4-stealth", &ct).map_err(|_| {
                anyhow!(tr!(
                    "wrong factors, or this is not a zlock archive",
                    "неверные факторы либо это не архив zlock"
                ))
            })?;
            let (h, len) = Hdr::parse(&pt)?;
            if h.flags & FLAG_STEALTH == 0 || h.salt != salt || pt[len..].iter().any(|&b| b != 0) {
                bail!(tr!("the header is corrupted", "заголовок повреждён"));
            }
            (h, pt[..len].to_vec(), 32 + ct.len() as u64)
        } else {
            let mut head = vec![0u8; 70_000.min(file_len as usize)];
            f.read_exact(&mut head)?;
            let (h, len) = Hdr::parse(&head)?;
            if h.flags & FLAG_STEALTH != 0 {
                bail!(tr!("the header is corrupted", "заголовок повреждён"));
            }
            (h, head[..len].to_vec(), len as u64)
        };
        let hh = h256(&[&hdr_bytes]);
        let prefix = hdr.prefix();
        let kfile = unwrap_k(&hdr, c, &prefix)?;
        let k_data = sub_key(&kfile, "data");
        let k_len = sub_key(&kfile, "len");
        let k_foot = sub_key(&kfile, "foot");

        // концовка и индекс
        if file_len < data_start + FOOTER_LEN as u64 + REC_OVERHEAD {
            bail!(tr!("the archive is truncated", "архив усечён"));
        }
        f.seek(SeekFrom::Start(file_len - FOOTER_LEN as u64))?;
        let mut fct = [0u8; FOOTER_LEN];
        f.read_exact(&mut fct)?;
        let fpt = open(&k_foot, &rec_nonce(K_FOOT, 0), &rec_aad(&hh, K_FOOT, 0), &fct)
            .map_err(|_| anyhow!(tr!("the archive is truncated or modified", "архив усечён или изменён")))?;
        let mut cur = Cur { b: &fpt, p: 0 };
        let index_off = cur.u64().unwrap_or(u64::MAX);
        let idx_rec_len = cur.u32().unwrap_or(0) as u64;
        if cur.take(4) != Some(b"ZEND") {
            bail!(tr!("the archive is corrupted", "архив повреждён"));
        }
        if index_off < data_start
            || index_off.checked_add(idx_rec_len + FOOTER_LEN as u64) != Some(file_len)
            || idx_rec_len > MAX_INDEX
        {
            bail!(tr!("the archive is truncated or modified", "архив усечён или изменён"));
        }
        let mut me = Archive4 {
            f,
            file_len,
            hh,
            k_data,
            k_len,
            data_start,
            index_off,
            seg_log: hdr.seg_log,
            padded: hdr.flags & FLAG_PAD != 0,
            files: Vec::new(),
            segs: Vec::new(),
            total: 0,
            signer: None,
            cache: None,
        };
        let idx = me.read_record(index_off, K_IDX, 0, MAX_INDEX)?;
        if idx.1 != index_off + idx_rec_len {
            bail!(tr!("the archive is corrupted", "архив повреждён"));
        }
        me.parse_index(&idx.0, hdr.flags & FLAG_SIGNED != 0, c)?;
        Ok(me)
    }

    /// Читает запись по смещению; возвращает расшифрованное и смещение следующей.
    fn read_record(&mut self, off: u64, kind: u8, ctr: u64, max: u64) -> Result<(Vec<u8>, u64)> {
        if off.checked_add(REC_OVERHEAD).is_none_or(|e| e > self.file_len) {
            bail!(tr!("the archive is truncated", "архив усечён"));
        }
        self.f.seek(SeekFrom::Start(off))?;
        let mut l = [0u8; 4];
        self.f.read_exact(&mut l)?;
        let len = (u32::from_le_bytes(l) ^ len_mask(&self.k_len, kind, ctr)) as u64;
        if len < 16 || len > max + 16 || off + 4 + len > self.file_len {
            bail!(tr!(
                "the archive is corrupted or modified",
                "архив повреждён или изменён"
            ));
        }
        let mut ct = vec![0u8; len as usize];
        self.f.read_exact(&mut ct)?;
        let pt = open(&self.k_data, &rec_nonce(kind, ctr), &rec_aad(&self.hh, kind, ctr), &ct)?;
        Ok((pt, off + 4 + len))
    }

    fn parse_index(&mut self, plain: &[u8], signed_flag: bool, c: &Creds4) -> Result<()> {
        let bad = || anyhow!(tr!("the archive index is corrupted", "индекс архива повреждён"));
        let mut cur = Cur { b: plain, p: 0 };
        if cur.u8().ok_or_else(bad)? != 1 || cur.u8().ok_or_else(bad)? != self.seg_log {
            return Err(bad());
        }
        let nfiles = cur.u32().ok_or_else(bad)? as usize;
        let total = cur.u64().ok_or_else(bad)?;
        let nseg = cur.u32().ok_or_else(bad)? as usize;
        let seg_size = 1u64 << self.seg_log;
        if nfiles > 5_000_000 || nseg as u64 != total.div_ceil(seg_size) {
            return Err(bad());
        }
        let mut files = Vec::with_capacity(nfiles);
        let mut expect = 0u64;
        for _ in 0..nfiles {
            let nl = cur.u16().ok_or_else(bad)? as usize;
            if nl == 0 || nl > MAX_NAME {
                return Err(bad());
            }
            let name = String::from_utf8(cur.take(nl).ok_or_else(bad)?.to_vec()).map_err(|_| bad())?;
            let size = cur.u64().ok_or_else(bad)?;
            let start = cur.u64().ok_or_else(bad)?;
            let sha: [u8; 32] = cur.take(32).ok_or_else(bad)?.try_into()?;
            if start != expect {
                return Err(bad());
            }
            expect = expect.checked_add(size).ok_or_else(bad)?;
            files.push(FileEntry { name, size, start, sha });
        }
        if expect != total {
            return Err(bad());
        }
        let mut segs = Vec::with_capacity(nseg);
        let mut next = self.data_start;
        let mut left = total;
        for i in 0..nseg {
            let off = cur.u64().ok_or_else(bad)?;
            let rec_len = cur.u32().ok_or_else(bad)?;
            let plain_len = cur.u32().ok_or_else(bad)?;
            let z = cur.u8().ok_or_else(bad)?;
            let want = left.min(seg_size);
            if off != next
                || plain_len as u64 != want
                || z > 1
                || (rec_len as u64) < REC_OVERHEAD
                || (rec_len as u64) > seg_size + 1024
            {
                return Err(bad());
            }
            next = off + rec_len as u64;
            left -= want;
            segs.push(SegEntry {
                off,
                rec_len,
                plain_len,
                zstd: z == 1,
            });
            let _ = i;
        }
        let body_end = cur.p;
        if next > self.index_off {
            return Err(bad());
        }
        let has_sig = cur.u8().ok_or_else(bad)?;
        if has_sig > 1 || (has_sig == 1) != signed_flag {
            bail!(tr!(
                "the signature was removed or added: the archive was modified",
                "подпись удалена или добавлена — архив изменён"
            ));
        }
        if has_sig == 1 {
            let pk = cur.take(sign::PUB_LEN).ok_or_else(bad)?.to_vec();
            let sig = cur.take(sign::SIG_LEN).ok_or_else(bad)?.to_vec();
            let spk = sign::SignPublic::from_bytes(&pk)?;
            if !spk.verify(&sig_message(&self.hh, &plain[..body_end]), &sig) {
                bail!(tr!(
                    "the sender's signature is INVALID: the archive was modified or forged",
                    "подпись отправителя НЕВЕРНА — архив изменён или подделан"
                ));
            }
            let pinned = match &c.verify_from {
                Some(p) => {
                    let want = sign::SignPublic::decode(&fs::read_to_string(p)?)?;
                    if want.as_bytes() != spk.as_bytes() {
                        bail!(tr!(
                            "the archive is signed by a different key (ID {}), expected {}",
                            "архив подписан другим ключом (ID {}), ожидался {}",
                            spk.id(),
                            want.id()
                        ));
                    }
                    true
                }
                None => false,
            };
            self.signer = Some(Signer {
                key_id: spk.id(),
                pinned,
            });
        } else if c.verify_from.is_some() {
            bail!(tr!(
                "the archive is not signed, but a sender key was required",
                "архив не подписан, а ключ отправителя требовался"
            ));
        }
        if cur.p != plain.len() {
            return Err(bad());
        }
        self.files = files;
        self.segs = segs;
        self.total = total;
        Ok(())
    }

    pub fn entries(&self) -> &[FileEntry] {
        &self.files
    }

    fn segment(&mut self, i: usize) -> Result<&[u8]> {
        if self.cache.as_ref().is_none_or(|(c, _)| *c != i) {
            let (off, rec_len, plain_len, z) = {
                let s = &self.segs[i];
                (s.off, s.rec_len, s.plain_len, s.zstd)
            };
            let max = (1u64 << self.seg_log) + 1024;
            let (pt, next) = self.read_record(off, K_SEG, i as u64, max)?;
            if next - off != rec_len as u64 {
                bail!(tr!(
                    "the archive is corrupted or modified",
                    "архив повреждён или изменён"
                ));
            }
            let data = if z {
                zstd::bulk::decompress(&pt, plain_len as usize).map_err(|_| {
                    anyhow!(tr!(
                        "the archive is corrupted or modified",
                        "архив повреждён или изменён"
                    ))
                })?
            } else {
                pt
            };
            if data.len() != plain_len as usize {
                bail!(tr!(
                    "the archive is corrupted or modified",
                    "архив повреждён или изменён"
                ));
            }
            self.cache = Some((i, data));
        }
        Ok(self.cache.as_ref().map(|(_, d)| d.as_slice()).unwrap_or(&[]))
    }

    /// Проходит выбранные файлы по порядку: отдаёт данные приёмнику и сверяет SHA-256 каждого файла.
    fn stream(
        &mut self,
        sel: &[usize],
        mut begin: impl FnMut(usize) -> Result<()>,
        mut sink: impl FnMut(usize, &[u8]) -> Result<()>,
        mut end: impl FnMut(usize) -> Result<()>,
    ) -> Result<()> {
        let seg_size = 1u64 << self.seg_log;
        for &fi in sel {
            let (name, size, start, sha) = {
                let f = &self.files[fi];
                (f.name.clone(), f.size, f.start, f.sha)
            };
            begin(fi)?;
            let mut h = Sha256::new();
            let mut pos = start;
            let mut left = size;
            while left > 0 {
                let si = (pos / seg_size) as usize;
                let in_off = (pos % seg_size) as usize;
                let seg = self.segment(si)?;
                let take = (seg.len() - in_off).min(left as usize);
                let part = &seg[in_off..in_off + take];
                h.update(part);
                sink(fi, part)?;
                pos += take as u64;
                left -= take as u64;
            }
            let got: [u8; 32] = h.finalize().into();
            if got != sha {
                bail!(tr!(
                    "{name}: content does not match its hash: the archive was modified",
                    "{name}: содержимое не совпадает с хешем — архив изменён"
                ));
            }
            end(fi)?;
        }
        Ok(())
    }

    /// Полная проверка: все сегменты, заполнение, отсутствие лишних данных, хеши всех файлов.
    pub fn verify_all(&mut self) -> Result<()> {
        let all: Vec<usize> = (0..self.files.len()).collect();
        self.stream(&all, |_| Ok(()), |_, _| Ok(()), |_| Ok(()))?;
        // сегменты без файлов (не бывает) и заполнение
        let mut off = self.segs.last().map_or(self.data_start, |s| s.off + s.rec_len as u64);
        let mut j = 0u64;
        while off < self.index_off {
            let (_, next) = self.read_record(off, K_PAD, j, (1 << 20) + 16)?;
            off = next;
            j += 1;
        }
        if off != self.index_off || (!self.padded && j != 0) {
            bail!(tr!(
                "the archive is corrupted or modified",
                "архив повреждён или изменён"
            ));
        }
        Ok(())
    }

    fn select(&self, only: &[String]) -> Vec<usize> {
        if only.is_empty() {
            return (0..self.files.len()).collect();
        }
        let norm = |s: &str| s.replace('\\', "/").trim_matches('/').to_string();
        let want: Vec<String> = only.iter().map(|s| norm(s)).collect();
        (0..self.files.len())
            .filter(|&i| {
                let n = &self.files[i].name;
                want.iter().any(|w| n == w || n.starts_with(&format!("{w}/")))
            })
            .collect()
    }

    /// Проверяет и распаковывает. `only` — имена файлов или папок (пусто = всё). Возвращает число файлов.
    pub fn extract(&mut self, dest: &Path, only: &[String]) -> Result<usize> {
        let sel = self.select(only);
        if sel.is_empty() {
            bail!(tr!("nothing matches the selection", "под выбор ничего не подходит"));
        }
        // 1. проверка до записи: всё или ничего
        if only.is_empty() {
            self.verify_all()?;
        } else {
            self.stream(&sel, |_| Ok(()), |_, _| Ok(()), |_| Ok(()))?;
        }
        // 2. план: безопасные пути, без повторов и без перезаписи
        let mut rels = Vec::with_capacity(sel.len());
        let mut seen = HashSet::new();
        for &i in &sel {
            let name = &self.files[i].name;
            let rel = safe_rel(name)?;
            if !seen.insert(rel.to_string_lossy().to_lowercase()) {
                bail!(tr!(
                    "entry {name:?} is duplicated: the archive was modified",
                    "запись {name:?} повторяется — архив изменён"
                ));
            }
            rels.push(rel);
        }
        fs::create_dir_all(dest)?;
        let root = dest.canonicalize()?;
        for rel in &rels {
            let out = root.join(rel);
            if fs::symlink_metadata(&out).is_ok() {
                bail!(tr!(
                    "{} already exists: extraction cancelled",
                    "{} уже существует — распаковка отменена",
                    out.display()
                ));
            }
        }
        // 3. запись; при ошибке созданное удаляется
        let mut created: Vec<PathBuf> = Vec::new();
        let cur: std::cell::RefCell<Option<File>> = std::cell::RefCell::new(None);
        let pos_of: std::collections::HashMap<usize, usize> = sel.iter().enumerate().map(|(k, &i)| (i, k)).collect();
        let res = {
            let created = &mut created;
            self.stream(
                &sel,
                |fi| {
                    let out = root.join(&rels[pos_of[&fi]]);
                    ensure_no_symlinks(&root, &out)?;
                    if let Some(p) = out.parent() {
                        fs::create_dir_all(p)?;
                    }
                    ensure_no_symlinks(&root, &out)?;
                    let f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&out)
                        .with_context(|| tr!("could not create {}", "не удалось создать {}", out.display()))?;
                    created.push(out);
                    *cur.borrow_mut() = Some(f);
                    Ok(())
                },
                |_, part| {
                    if let Some(f) = cur.borrow_mut().as_mut() {
                        f.write_all(part)?;
                    }
                    Ok(())
                },
                |_| {
                    if let Some(f) = cur.borrow_mut().take() {
                        f.sync_all()?;
                    }
                    Ok(())
                },
            )
        };
        if let Err(e) = res {
            drop(cur);
            for p in created.iter().rev() {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }
        Ok(sel.len())
    }
}

/// Распаковывает архив ZLOCK4.
pub fn unpack(archive: &Path, dest: &Path, c: &Creds4, only: &[String]) -> Result<usize> {
    Archive4::open(archive, c)?.extract(dest, only)
}

/// Список файлов (после ввода факторов): имя и размер.
/// Имя и размер файла в архиве.
pub type ListEntry = (String, u64);

pub fn list(archive: &Path, c: &Creds4) -> Result<(Vec<ListEntry>, Option<Signer>)> {
    let a = Archive4::open(archive, c)?;
    Ok((a.files.iter().map(|f| (f.name.clone(), f.size)).collect(), a.signer))
}

/// Сборка `FactorSecrets` из строк (общая для CLI): нормализация NFC/NFKC и проверки стойкости, как у ZLOCK3.
pub fn secrets_from(
    strict: bool,
    hw: bool,
    hwid_override: Option<&str>,
    phrase: Option<&str>,
    password: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<FactorSecrets> {
    let f = Factors {
        hw,
        phrase: phrase.is_some(),
        password: password.is_some(),
        pq: false,
    };
    let mut s = FactorSecrets::default();
    if f.any() {
        let b = kdf::build_secrets(f, strict, hwid_override, phrase, password)?;
        s.hw = b.hw;
        s.phrase = b.phrase;
        s.password = b.password;
    }
    if let Some(p) = keyfile {
        s.keyfile = Some(keyfile_digest(p)?);
    }
    Ok(s)
}

// ---------- тесты ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zlock4-{tag}-{}", OsRng.next_u64()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Несколько файлов: текст (хорошо сжимается), случайные данные на несколько сегментов, пустой файл.
    fn fixture(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmp(tag);
        let data = d.join("data");
        fs::create_dir_all(data.join("sub")).unwrap();
        fs::write(data.join("a.txt"), "hello zlock4 ".repeat(5000)).unwrap();
        let mut big = vec![0u8; 300_000];
        OsRng.fill_bytes(&mut big);
        fs::write(data.join("sub/random.bin"), &big).unwrap();
        fs::write(data.join("sub/empty"), b"").unwrap();
        fs::write(data.join("тест.txt"), "юникод").unwrap();
        (d, data)
    }

    fn pw(p: &str) -> FactorSecrets {
        secrets_from(true, false, None, None, Some(p), None).unwrap()
    }

    fn opts(data: &Path, out: PathBuf, secrets: FactorSecrets) -> PackOpts4 {
        PackOpts4 {
            inputs: vec![data.to_path_buf()],
            output: out,
            secrets,
            seg_log: 14, // 16 КиБ: несколько сегментов даже на малых данных
            ..Default::default()
        }
    }

    fn creds(p: &str) -> Creds4 {
        Creds4 {
            secrets: pw(p),
            ..Default::default()
        }
    }

    fn same_tree(a: &Path, b: &Path) {
        for name in ["a.txt", "sub/random.bin", "sub/empty", "тест.txt"] {
            assert_eq!(
                fs::read(a.join(name)).unwrap(),
                fs::read(b.join(name)).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn roundtrip_compress_and_wrong_password() {
        let (d, data) = fixture("rt");
        let out = pack(opts(&data, d.join("x"), pw("password-1"))).unwrap();
        // сжатие работает: текст ужимается сильно
        assert!(fs::metadata(&out).unwrap().len() < 340_000);
        assert!(unpack(&out, &d.join("bad"), &creds("password-2"), &[]).is_err());
        assert!(!d.join("bad").exists());
        let n = unpack(&out, &d.join("o"), &creds("password-1"), &[]).unwrap();
        assert_eq!(n, 4);
        same_tree(&data, &d.join("o/data"));
        // повторная распаковка не перезаписывает
        assert!(unpack(&out, &d.join("o"), &creds("password-1"), &[]).is_err());
        // открытый заголовок читается без секретов
        let s = summary(&out).unwrap();
        assert!(s.compressed && !s.signed && s.factors == "password");
    }

    #[test]
    fn partial_extraction_and_list() {
        let (d, data) = fixture("part");
        let out = pack(opts(&data, d.join("x"), pw("password-1"))).unwrap();
        let (names, signer) = list(&out, &creds("password-1")).unwrap();
        assert!(signer.is_none() && names.len() == 4);
        assert!(names.iter().any(|(n, s)| n == "data/sub/random.bin" && *s == 300_000));
        unpack(&out, &d.join("p"), &creds("password-1"), &["data/sub".into()]).unwrap();
        assert!(d.join("p/data/sub/random.bin").is_file() && !d.join("p/data/a.txt").exists());
        assert!(unpack(&out, &d.join("p2"), &creds("password-1"), &["nope".into()]).is_err());
    }

    #[test]
    fn tampering_anywhere_is_rejected_and_nothing_is_written() {
        let (d, data) = fixture("tamper");
        let mut o = opts(&data, d.join("x"), pw("password-1"));
        o.pad = true;
        let out = pack(o).unwrap();
        let orig = fs::read(&out).unwrap();
        let n = orig.len();
        // позиции: заголовок, начало, середина, конец данных, индекс, концовка
        for pos in [10, 80, 200, n / 4, n / 2, n - 200, n - 40, n - 5] {
            let mut b = orig.clone();
            b[pos] ^= 1;
            fs::write(&out, &b).unwrap();
            let dst = d.join(format!("t{pos}"));
            assert!(
                unpack(&out, &dst, &creds("password-1"), &[]).is_err(),
                "порча байта {pos} не обнаружена"
            );
            assert!(!dst.exists(), "после ошибки появились файлы ({pos})");
        }
        // усечение и дописывание
        fs::write(&out, &orig[..n - 1]).unwrap();
        assert!(unpack(&out, &d.join("tr"), &creds("password-1"), &[]).is_err());
        let mut longer = orig.clone();
        longer.push(0);
        fs::write(&out, &longer).unwrap();
        assert!(unpack(&out, &d.join("ex"), &creds("password-1"), &[]).is_err());
        fs::write(&out, &orig).unwrap();
        assert!(unpack(&out, &d.join("ok"), &creds("password-1"), &[]).is_ok());
    }

    #[test]
    fn swapping_segments_is_detected() {
        let (d, data) = fixture("swap");
        let out = pack(opts(&data, d.join("x"), pw("password-1"))).unwrap();
        let a = Archive4::open(&out, &creds("password-1")).unwrap();
        assert!(a.segs.len() >= 3);
        let (s0, s1) = (&a.segs[1], &a.segs[2]);
        let mut b = fs::read(&out).unwrap();
        // меняем местами содержимое двух сегментов одной длины (меняются только равные записи)
        if s0.rec_len == s1.rec_len {
            let (o0, o1, l) = (s0.off as usize, s1.off as usize, s0.rec_len as usize);
            let t = b[o0..o0 + l].to_vec();
            b.copy_within(o1..o1 + l, o0);
            b[o1..o1 + l].copy_from_slice(&t);
            drop(a);
            fs::write(&out, &b).unwrap();
            assert!(unpack(&out, &d.join("o"), &creds("password-1"), &[]).is_err());
        }
    }

    #[test]
    fn multiple_recipients_and_factor_and() {
        let (d, data) = fixture("rcpt");
        let (f1, k1) = pq::keygen("alice-pass").unwrap();
        let (f2, k2) = pq::keygen("bob-pass12").unwrap();
        let (_, k3) = pq::keygen("eve-pass12").unwrap();
        let (pub1, pub2) = (d.join("a.pub"), d.join("b.pub"));
        fs::write(&pub1, k1.public.encode()).unwrap();
        fs::write(&pub2, k2.public.encode()).unwrap();
        let (key1, key2) = (d.join("a.key"), d.join("b.key"));
        fs::write(&key1, &f1).unwrap();
        fs::write(&key2, &f2).unwrap();
        let _ = k3;
        // только получатели
        let mut o = opts(&data, d.join("x"), FactorSecrets::default());
        o.recipients = vec![pub1.clone(), pub2.clone()];
        let out = pack(o).unwrap();
        for (key, pass, tag) in [(&key1, "alice-pass", "a"), (&key2, "bob-pass12", "b")] {
            let c = Creds4 {
                key_path: Some(key.clone()),
                key_password: Some(Zeroizing::new(pass.into())),
                ..Default::default()
            };
            unpack(&out, &d.join(tag), &c, &[]).unwrap();
            same_tree(&data, &d.join(tag).join("data"));
        }
        // чужой ключ
        let (f3, _) = pq::keygen("eve-pass12").unwrap();
        let key3 = d.join("e.key");
        fs::write(&key3, f3).unwrap();
        let c = Creds4 {
            key_path: Some(key3),
            key_password: Some(Zeroizing::new("eve-pass12".into())),
            ..Default::default()
        };
        assert!(unpack(&out, &d.join("e"), &c, &[]).is_err());
        // получатель И пароль
        let mut o = opts(&data, d.join("y"), pw("password-1"));
        o.recipients = vec![pub1];
        let out2 = pack(o).unwrap();
        let mut c = Creds4 {
            key_path: Some(key1.clone()),
            key_password: Some(Zeroizing::new("alice-pass".into())),
            ..Default::default()
        };
        assert!(unpack(&out2, &d.join("n1"), &c, &[]).is_err(), "ключ без пароля");
        c.secrets = pw("password-1");
        unpack(&out2, &d.join("n2"), &c, &[]).unwrap();
        c.secrets = pw("password-X");
        assert!(unpack(&out2, &d.join("n3"), &c, &[]).is_err());
    }

    #[test]
    fn threshold_two_of_three() {
        let (d, data) = fixture("thr");
        let kf = d.join("token.bin");
        fs::write(&kf, b"usb token contents").unwrap();
        let mk = |pass: Option<&str>, phrase: Option<&str>, key: bool| {
            secrets_from(true, false, None, phrase, pass, key.then_some(kf.as_path())).unwrap()
        };
        let mut o = opts(
            &data,
            d.join("x"),
            mk(Some("password-1"), Some("one two three four"), true),
        );
        o.threshold = Some(2);
        let out = pack(o).unwrap();
        let s = summary(&out).unwrap();
        assert_eq!(s.threshold, Some((2, 3)));
        let try_with = |sec: FactorSecrets, tag: &str| {
            unpack(
                &out,
                &d.join(tag),
                &Creds4 {
                    secrets: sec,
                    ..Default::default()
                },
                &[],
            )
        };
        assert!(try_with(mk(Some("password-1"), None, false), "one").is_err());
        assert!(try_with(mk(None, Some("one two three four"), false), "one2").is_err());
        assert!(try_with(mk(Some("password-1"), Some("one two three four"), false), "ab").is_ok());
        assert!(try_with(mk(Some("password-1"), None, true), "ac").is_ok());
        assert!(try_with(mk(None, Some("one two three four"), true), "bc").is_ok());
        // две верхние, но одна неверная
        assert!(try_with(mk(Some("password-1"), Some("wrong wrong wrong wrong"), false), "bad").is_err());
        // k >= n запрещено
        let mut o = opts(
            &data,
            d.join("z"),
            mk(Some("password-1"), Some("one two three four"), true),
        );
        o.threshold = Some(3);
        assert!(pack(o).is_err());
    }

    #[test]
    fn signature_valid_pinned_and_forged() {
        let (d, data) = fixture("sig");
        let (skey, kb) = sign::keygen("sign-pass1").unwrap();
        let skey_path = d.join("me.skey");
        fs::write(&skey_path, skey).unwrap();
        let spub = d.join("me.spub");
        fs::write(&spub, kb.public.encode()).unwrap();
        let mut o = opts(&data, d.join("x"), pw("password-1"));
        o.sign = Some((skey_path.clone(), Zeroizing::new("sign-pass1".into())));
        let out = pack(o).unwrap();
        // без закрепления: подпись верна, но не доверенная
        let a = Archive4::open(&out, &creds("password-1")).unwrap();
        assert!(!a.signer.as_ref().unwrap().pinned);
        assert_eq!(a.signer.as_ref().unwrap().key_id, kb.public.id());
        // закреплена правильным ключом
        let mut c = creds("password-1");
        c.verify_from = Some(spub);
        let a = Archive4::open(&out, &c).unwrap();
        assert!(a.signer.unwrap().pinned);
        // другой ключ
        let (_, other) = sign::keygen("other-pass1").unwrap();
        let other_pub = d.join("other.spub");
        fs::write(&other_pub, other.public.encode()).unwrap();
        c.verify_from = Some(other_pub.clone());
        assert!(Archive4::open(&out, &c).is_err());
        // неподписанный архив при требовании подписи
        let plain = pack(opts(&data, d.join("u"), pw("password-1"))).unwrap();
        assert!(Archive4::open(&plain, &c).is_err());
        // «получатель» (знает пароль, значит и K) не может подменить индекс и подпись: порча индекса ловится
        let mut b = fs::read(&out).unwrap();
        let n = b.len();
        b[n - 3000] ^= 1;
        fs::write(&out, b).unwrap();
        assert!(unpack(&out, &d.join("o"), &creds("password-1"), &[]).is_err());
    }

    #[test]
    fn padding_hides_exact_size_and_is_verified() {
        let d = tmp("pad");
        let data = d.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut sizes = Vec::new();
        for (i, len) in [100_000usize, 100_700, 101_400].iter().enumerate() {
            let mut v = vec![0u8; *len];
            OsRng.fill_bytes(&mut v);
            fs::write(data.join("f.bin"), &v).unwrap();
            let mut o = opts(&data, d.join(format!("p{i}")), pw("password-1"));
            o.pad = true;
            o.compress = None;
            o.seg_log = 20;
            let out = pack(o).unwrap();
            sizes.push(fs::metadata(&out).unwrap().len());
            assert!(unpack(&out, &d.join(format!("o{i}")), &creds("password-1"), &[]).is_ok());
        }
        // каждый размер — «круглое» значение Padmé: точная длина данных не видна
        assert!(sizes.iter().all(|&z| padme(z) == z), "{sizes:?}");
        for l in [1u64, 2, 100, 1000, 12345, 1 << 20, 987_654_321] {
            let p = padme(l);
            assert!(p >= l && (p - l) as f64 <= l as f64 * 0.125 + 1.0, "{l} -> {p}");
        }
        for b in [20u64, 21, 39, 40, 1000, (1 << 20) + 20, (1 << 20) + 21, 3 << 20] {
            assert_eq!(split_pad(b).iter().map(|x| x + REC_OVERHEAD).sum::<u64>(), b, "{b}");
        }
    }

    #[test]
    fn stealth_has_no_magic_and_needs_the_flag() {
        let (d, data) = fixture("stealth");
        let mut o = opts(&data, d.join("x"), pw("password-1"));
        o.stealth = true;
        o.pad = true;
        let out = pack(o).unwrap();
        let b = fs::read(&out).unwrap();
        assert!(!b.starts_with(MAGIC) && !sniff(&out).unwrap());
        assert!(b.windows(4).all(|w| w != MAGIC), "магия не должна встречаться");
        // без флага — не распознаётся
        assert!(unpack(&out, &d.join("n"), &creds("password-1"), &[]).is_err());
        let mut c = creds("password-1");
        c.stealth = true;
        unpack(&out, &d.join("ok"), &c, &[]).unwrap();
        same_tree(&data, &d.join("ok/data"));
        c.secrets = pw("password-2");
        assert!(unpack(&out, &d.join("bad"), &c, &[]).is_err());
        // stealth нельзя с получателями
        let mut o = opts(&data, d.join("y"), FactorSecrets::default());
        o.stealth = true;
        o.recipients = vec![d.join("none.pub")];
        assert!(pack(o).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_command_equals_keyfile_with_same_content() {
        let d = std::env::temp_dir().join(format!("zlock-kc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("k");
        std::fs::write(&f, "secret-bytes").unwrap();
        let by_cmd = keyfile_digest(Path::new(&format!("cmd:cat {}", f.display()))).unwrap();
        assert_eq!(*by_cmd, *keyfile_digest(&f).unwrap());
        assert!(keyfile_digest(Path::new("cmd:false")).is_err());
        assert!(keyfile_digest(Path::new("cmd:true")).is_err(), "пустой вывод запрещён");
        assert!(keyfile_digest(Path::new("cmd:/nonexistent/prog")).is_err());
    }

    #[test]
    fn keyfile_factor_and_missing_factor_message() {
        let (d, data) = fixture("kf");
        let kf = d.join("usb.key.bin");
        fs::write(&kf, b"secret file").unwrap();
        let both = secrets_from(true, false, None, None, Some("password-1"), Some(&kf)).unwrap();
        let out = pack(opts(&data, d.join("x"), both)).unwrap();
        let e = unpack(&out, &d.join("a"), &creds("password-1"), &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("keyfile"), "{e}");
        let ok = Creds4 {
            secrets: secrets_from(false, false, None, None, Some("password-1"), Some(&kf)).unwrap(),
            ..Default::default()
        };
        unpack(&out, &d.join("b"), &ok, &[]).unwrap();
        fs::write(&kf, b"other file").unwrap();
        let changed = Creds4 {
            secrets: secrets_from(false, false, None, None, Some("password-1"), Some(&kf)).unwrap(),
            ..Default::default()
        };
        assert!(unpack(&out, &d.join("c"), &changed, &[]).is_err());
    }

    #[test]
    fn rejects_unsafe_input_options() {
        let (d, data) = fixture("opts");
        // нет факторов
        assert!(pack(opts(&data, d.join("x"), FactorSecrets::default())).is_err());
        // порог без факторов, 2 фактора
        let mut o = opts(&data, d.join("y"), pw("password-1"));
        o.threshold = Some(2);
        assert!(pack(o).is_err());
        // пустой набор
        let empty = d.join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert!(pack(opts(&empty, d.join("z"), pw("password-1"))).is_err());
        assert!(!d.join("z.zlock-tmp").exists());
        // мусор вместо заголовка
        fs::write(d.join("junk.zlock"), vec![0x5au8; 500]).unwrap();
        assert!(Archive4::open(&d.join("junk.zlock"), &creds("password-1")).is_err());
    }

    #[test]
    fn gui_path_detects_describes_and_unpacks_v4() {
        use crate::archive::{describe, detect, unpack_with_credentials, Credentials, Kind};
        let (d, data) = fixture("gui");
        let out = pack(opts(&data, d.join("x"), pw("password-1"))).unwrap();
        assert!(matches!(detect(&out).unwrap(), Kind::V4));
        let i = describe(&out).unwrap();
        assert_eq!(i.factors, "password");
        assert!(i.hidden && i.format.contains("ZLOCK4"));
        let c = |p: &str| Credentials {
            password: Some(Zeroizing::new(p.into())),
            ..Default::default()
        };
        assert!(unpack_with_credentials(&out, &d.join("bad"), c("nope-nope-1")).is_err());
        unpack_with_credentials(&out, &d.join("ok"), c("password-1")).unwrap();
        same_tree(&data, &d.join("ok/data"));
    }
}
