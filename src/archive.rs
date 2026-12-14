// zlock — упаковка, проверка и распаковка архивов
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Формат: обычный ZIP, каждая запись — WinZip AES-256 (AE-2).
// Комментарий архива — заголовок ZLOCK2 (входит в материал ключа).
// Последняя запись `.zlock/manifest` (тоже зашифрована) хранит SHA-256,
// размер и имя каждого файла: так аутентифицируются имена и состав архива,
// чего сам формат ZIP AES не делает.

use crate::tr;
use anyhow::{bail, Context, Result};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;
use zeroize::Zeroizing;
use zip::read::ZipFile;
use zip::result::ZipError;
use zip::write::FileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::formats::{self, Foreign, Format};
use crate::kdf::{self, Factors, KdfParams, Secrets};
use crate::pq;

/// Версия формата, которую создаёт zlock. ZLOCK3 скрывает имена, размеры и число файлов;
/// ZLOCK2 (имена видны, манифест SHA-256) по-прежнему читается.
const VERSION: u8 = 3;
/// Единственная запись контейнера ZLOCK3: внутри — зашифрованный поток с файлами.
const PAYLOAD: &str = "payload.bin";
const P_MAGIC: &[u8; 4] = b"ZLP1";
const P_TRAILER: &[u8] = b"zlock-trailer-v1";
const MAX_NAME: usize = 8192;
const MANIFEST: &str = ".zlock/manifest";
const MANIFEST_V: &str = "zlock-manifest-v1";

/// Собственное расширение архивов zlock (внутри по-прежнему ZIP).
pub const EXT: &str = "zlock";

fn ext_is(p: &Path, want: &str) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(want))
}

/// Путь создаваемого архива с расширением `.zlock`:
/// `a.zlock` остаётся, `a.zip` → `a.zlock`, всё остальное получает `.zlock` в конец.
pub fn archive_path(p: &Path) -> PathBuf {
    formats::output_path(Format::Zlock, p)
}

/// Что за файл: архив zlock (по заголовку) или обычный ZIP.
#[derive(Debug)]
pub enum Kind {
    Zlock(Header),
    /// ZLOCK4: сегментный формат (см. `v4`).
    V4,
    Plain {
        encrypted: bool,
    },
    /// 7z, RAR, tar(.gz/.bz2/.xz/.zst): не zlock, распознаются по сигнатуре.
    Foreign {
        format: Foreign,
        encrypted: bool,
    },
}

/// Определяет тип архива по комментарию ZIP, а не по расширению.
/// Файл `.zlock` без заголовка zlock отвергается: иначе подмена архива обычным ZIP
/// (понижение защиты) прошла бы молча.
pub fn detect(archive: &Path) -> Result<Kind> {
    if crate::v4::sniff(archive).unwrap_or(false) {
        return Ok(Kind::V4);
    }
    if let Some(format) = formats::sniff(archive)? {
        if ext_is(archive, EXT) {
            bail!(tr!(
                "not a zlock archive (the .{EXT} file has no zlock header)",
                "это не архив zlock (у файла .{EXT} нет заголовка zlock)"
            ));
        }
        let encrypted = formats::inspect(archive, format)?.encrypted;
        return Ok(Kind::Foreign { format, encrypted });
    }
    let mut za = ZipArchive::new(File::open(archive)?)?;
    if za.comment().starts_with(b"ZLOCK") {
        let c = std::str::from_utf8(za.comment()).context(tr!("not a zlock archive", "это не архив zlock"))?;
        return Ok(Kind::Zlock(Header::parse(c)?));
    }
    if ext_is(archive, EXT) {
        bail!(tr!(
            "not a zlock archive (the .{EXT} file has no zlock header)",
            "это не архив zlock (у файла .{EXT} нет заголовка zlock)"
        ));
    }
    let mut encrypted = false;
    for i in 0..za.len() {
        if za.by_index_raw(i)?.encrypted() {
            encrypted = true;
            break;
        }
    }
    Ok(Kind::Plain { encrypted })
}

#[derive(Debug)]
pub struct Header {
    /// 2 — имена видны (старый формат), 3 — имена, размеры и число файлов скрыты.
    pub version: u8,
    pub f: Factors,
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub rid: Option<String>,
    pub capsule: Option<Vec<u8>>,
}

impl Header {
    fn encode(&self) -> String {
        let mut s = format!(
            "ZLOCK{};f={};s={};a={}",
            self.version,
            self.f.to_tag(),
            hex::encode(&self.salt),
            self.kdf.encode()
        );
        if let (Some(r), Some(c)) = (&self.rid, &self.capsule) {
            s.push_str(&format!(";r={r};k={}", hex::encode(c)));
        }
        s
    }

    fn parse(s: &str) -> Result<Self> {
        let mut parts = s.split(';');
        let version = match parts.next() {
            Some("ZLOCK3") => 3,
            Some("ZLOCK2") => 2,
            Some("ZLOCK1") => bail!(tr!(
                "this is a v1 archive; extract it with zlock 0.1",
                "архив формата v1 — распакуйте его zlock 0.1"
            )),
            _ => bail!(tr!("not a zlock archive", "это не архив zlock")),
        };
        let mut kv = HashMap::new();
        for p in parts {
            let (k, v) = p
                .split_once('=')
                .context(tr!("corrupted header", "повреждённый заголовок"))?;
            if !matches!(k, "f" | "s" | "a" | "r" | "k") || kv.insert(k, v).is_some() {
                bail!(tr!("corrupted header (field {k})", "повреждённый заголовок (поле {k})"));
            }
        }
        let f = Factors::parse(kv.get("f").context(tr!("factors are missing", "нет факторов"))?)?;
        let salt = hex::decode(kv.get("s").context(tr!("salt is missing", "нет соли"))?)?;
        if salt.len() != 16 {
            bail!(tr!("invalid salt length", "неверная длина соли"));
        }
        let kdf = KdfParams::parse(
            kv.get("a")
                .context(tr!("KDF parameters are missing", "нет параметров KDF"))?,
        )?;
        let rid = kv.get("r").map(|s| s.to_string());
        let capsule = kv.get("k").map(hex::decode).transpose()?;
        if f.pq != (rid.is_some() && capsule.is_some()) || capsule.as_ref().is_some_and(|c| c.len() != pq::CAPSULE_LEN)
        {
            bail!(tr!(
                "header does not match the pq factor",
                "заголовок не согласован с фактором pq"
            ));
        }
        Ok(Self {
            version,
            f,
            salt,
            kdf,
            rid,
            capsule,
        })
    }
}

pub struct PackOpts {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    pub factors: Factors,
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub recipient: Option<PathBuf>,
    pub for_hwid: Option<String>,
    pub allow_weak: bool,
    pub force: bool,
    /// Формат архива (по умолчанию zlock).
    pub format: Format,
    /// Создать рядом файл `<архив>.sha256` с контрольной суммой.
    pub sha256: bool,
}

pub(crate) fn copy_hash<R: Read, W: Write>(r: &mut R, w: &mut W) -> io::Result<(u64, String)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        w.write_all(&buf[..k])?;
        n += k as u64;
    }
    Ok((n, hex::encode(h.finalize())))
}

pub(crate) fn collect(inputs: &[PathBuf], skip: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for input in inputs {
        let abs = input
            .canonicalize()
            .with_context(|| tr!("path not found: {}", "путь не найден: {}", input.display()))?;
        let base = abs.parent().map(Path::to_path_buf).unwrap_or_else(|| abs.clone());
        for e in WalkDir::new(&abs).follow_links(false) {
            let e = e?;
            if e.file_type().is_symlink() {
                eprintln!(
                    "{}",
                    tr!(
                        "⚠ symbolic link skipped: {}",
                        "⚠ символическая ссылка пропущена: {}",
                        e.path().display()
                    )
                );
            }
            if !e.file_type().is_file() || skip.iter().any(|s| s == e.path()) {
                continue;
            }
            let name = e
                .path()
                .strip_prefix(&base)?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if name.is_empty() || name.contains(['\n', '\r']) || name.starts_with(".zlock/") {
                bail!(tr!("invalid file name: {name:?}", "недопустимое имя файла: {name:?}"));
            }
            if !seen.insert(name.clone()) {
                bail!(tr!(
                    "two input files map to the same archive name: {name}",
                    "два входных файла дают одно имя в архиве: {name}"
                ));
            }
            out.push((e.path().to_path_buf(), name));
        }
    }
    if out.is_empty() {
        bail!(tr!("there are no files to pack", "нет файлов для упаковки"));
    }
    Ok(out)
}

/// Создаёт архив и возвращает его итоговый путь (с расширением `.zlock`).
pub fn pack(o: PackOpts) -> Result<PathBuf> {
    let output = formats::output_path(o.format, &o.output);
    if output.exists() && !o.force {
        bail!(tr!(
            "{} already exists (allow overwriting)",
            "{} уже существует (разрешите перезапись)",
            output.display()
        ));
    }
    if o.format == Format::Zlock {
        pack_zlock(&o, &output)?;
    } else {
        pack_other(&o, &output)?;
    }
    if o.sha256 {
        formats::write_sidecar(&output)?;
    }
    Ok(output)
}

/// ZIP / 7z / tar.gz: только пароль (или без шифрования для tar.gz).
fn pack_other(o: &PackOpts, output: &Path) -> Result<()> {
    let f = o.factors;
    if f.hw || f.phrase || f.pq || o.recipient.is_some() || o.for_hwid.is_some() {
        bail!(tr!(
            "this format supports only a password; phrase, hardware and recipient key need the zlock format",
            "этот формат поддерживает только пароль; фраза, привязка к железу и ключ получателя доступны в формате zlock"
        ));
    }
    let password = if o.format.encrypts() {
        let p = o
            .password
            .as_ref()
            .filter(|_| f.password)
            .context(tr!("the password is missing", "не задан пароль"))?;
        if p.chars().count() < 8 {
            bail!(tr!(
                "the password must be at least 8 characters",
                "пароль должен быть не короче 8 символов"
            ));
        }
        Some(p.as_str())
    } else {
        if f.password {
            bail!(tr!(
                "tar.gz cannot be encrypted: choose zip, 7z or zlock for a password",
                "tar.gz нельзя зашифровать: для пароля выберите zip, 7z или zlock"
            ));
        }
        None
    };
    formats::pack_standard(o.format, &o.inputs, output, password)
}

fn pack_zlock(o: &PackOpts, output: &Path) -> Result<()> {
    let f = o.factors;
    let output = output.to_path_buf();
    if !f.any() {
        bail!(tr!(
            "choose a factor: password, phrase, hardware or recipient key",
            "укажите фактор: пароль, фразу, железо или ключ получателя"
        ));
    }
    if f.pq != o.recipient.is_some() {
        bail!(tr!(
            "the pq factor and the public key file do not match",
            "фактор pq и файл публичного ключа не согласованы"
        ));
    }
    if f.hw && !(f.phrase || f.password || f.pq) && !o.allow_weak {
        bail!(tr!("hardware binding alone is weak: any local user can read the HWID. Add a password, phrase or recipient key (or explicitly allow weak protection)", "одиночная привязка к железу — слабая защита: HWID доступен любому локальному пользователю. Добавьте пароль, фразу или ключ получателя (либо явно разрешите слабую защиту)"));
    }
    let recipient = o
        .recipient
        .as_ref()
        .map(|p| {
            fs::read_to_string(p)
                .with_context(|| tr!("could not read {}", "не прочитан {}", p.display()))
                .and_then(|s| pq::PublicKeyBundle::decode(&s))
        })
        .transpose()?;
    let secrets = kdf::build_secrets(
        f,
        true,
        o.for_hwid.as_deref(),
        o.phrase.as_ref().map(|s| s.as_str()),
        o.password.as_ref().map(|s| s.as_str()),
    )?;
    pack_with(&o.inputs, &output, f, secrets, recipient.as_ref())
}

/// Пишет во временный файл и атомарно переименовывает: при ошибке не остаётся полуархива.
pub fn pack_with(
    inputs: &[PathBuf],
    output: &Path,
    f: Factors,
    secrets: Secrets,
    recipient: Option<&pq::PublicKeyBundle>,
) -> Result<()> {
    pack_impl(inputs, output, f, secrets, recipient, VERSION)
}

fn pack_impl(
    inputs: &[PathBuf],
    output: &Path,
    f: Factors,
    mut secrets: Secrets,
    recipient: Option<&pq::PublicKeyBundle>,
    version: u8,
) -> Result<()> {
    let mut salt = vec![0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let (rid, capsule) = match recipient {
        Some(pk) => {
            let (c, ss) = pq::encapsulate(pk)?;
            secrets.pq = Some(ss);
            (Some(pk.id()), Some(c))
        }
        None => (None, None),
    };
    let header = Header {
        version,
        f,
        salt,
        kdf: KdfParams::default(),
        rid,
        capsule,
    };
    let header_str = header.encode();
    let key = kdf::derive_key(&header_str, &secrets, &header.salt, header.kdf)?;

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
        let files = collect(inputs, &skip)?;
        let mut zip = ZipWriter::new(file);
        zip.set_comment(header_str.clone())?;
        #[cfg(test)]
        if version == 2 {
            write_v2(&mut zip, &files, &key)?;
        } else {
            write_v3(&mut zip, &files, &key)?;
        }
        #[cfg(not(test))]
        write_v3(&mut zip, &files, &key)?;
        zip.finish()?.sync_all()?;
        Ok(())
    })();
    match result {
        Ok(()) => fs::rename(&tmp, output).context(tr!(
            "could not rename the temporary archive",
            "не удалось переименовать временный архив"
        )),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// ZLOCK3: ZIP с одной зашифрованной записью (AES-256, без сжатия снаружи), внутри — поток
/// `deflate(ZLP1 | файлы | трейлер)`. Снаружи видны только размер контейнера и имя `payload.bin`.
fn write_v3(zip: &mut ZipWriter<File>, files: &[(PathBuf, String)], key: &str) -> Result<()> {
    let opts: FileOptions<()> = FileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .large_file(true)
        .with_aes_encryption(AesMode::Aes256, key);
    zip.start_file(PAYLOAD, opts)?;
    let mut enc = DeflateEncoder::new(&mut *zip, Compression::default());
    write_payload(&mut enc, files)?;
    enc.finish()?;
    Ok(())
}

fn write_payload<W: Write>(w: &mut W, files: &[(PathBuf, String)]) -> Result<()> {
    w.write_all(P_MAGIC)?;
    let mut trailer = Sha256::new();
    trailer.update(P_TRAILER);
    for (path, name) in files {
        let mut f = File::open(path)?;
        let size = f.metadata()?.len();
        let nb = name.as_bytes();
        let head = [&[1u8][..], &(nb.len() as u32).to_be_bytes(), nb, &size.to_be_bytes()].concat();
        w.write_all(&head)?;
        let (n, hash) = copy_hash(&mut (&mut f).take(size), w)?;
        if n != size {
            bail!(tr!(
                "{name}: the file changed while packing",
                "{name}: файл изменился во время упаковки"
            ));
        }
        let hash = hex::decode(hash)?;
        w.write_all(&hash)?;
        trailer.update([&(nb.len() as u32).to_be_bytes()[..], nb, &size.to_be_bytes(), &hash].concat());
    }
    w.write_all(&[0])?;
    w.write_all(&(files.len() as u32).to_be_bytes())?;
    w.write_all(&trailer.finalize())?;
    Ok(())
}

#[cfg(test)]
fn write_v2(zip: &mut ZipWriter<File>, files: &[(PathBuf, String)], key: &str) -> Result<()> {
    let opts: FileOptions<()> = FileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(true)
        .with_aes_encryption(AesMode::Aes256, key);
    let mut manifest = format!("{MANIFEST_V}\n");
    for (path, name) in files {
        zip.start_file(name.as_str(), opts)?;
        let (size, hash) = copy_hash(&mut File::open(path)?, zip)?;
        manifest.push_str(&format!("{hash} {size} {name}\n"));
    }
    zip.start_file(MANIFEST, opts)?;
    zip.write_all(manifest.as_bytes())?;
    Ok(())
}

fn corrupted(e: io::Error) -> anyhow::Error {
    anyhow::anyhow!(tr!(
        "the archive is truncated, corrupted or was modified ({e})",
        "архив усечён, повреждён или изменён ({e})"
    ))
}

fn take<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut b = [0u8; N];
    r.read_exact(&mut b).map_err(corrupted)?;
    Ok(b)
}

/// Разбирает поток файлов. Для каждого файла вызывает `open_out(имя)` и пишет в полученный приёмник;
/// сверяет SHA-256 каждого файла, число записей и хеш-трейлер, требует конец потока без «хвоста».
fn walk_payload<R: Read>(r: &mut R, mut open_out: impl FnMut(&str) -> Result<Box<dyn Write>>) -> Result<()> {
    if &take::<4>(r)? != P_MAGIC {
        bail!(tr!("the archive is corrupted", "архив повреждён"));
    }
    let mut trailer = Sha256::new();
    trailer.update(P_TRAILER);
    let mut count: u32 = 0;
    loop {
        match take::<1>(r)?[0] {
            1 => {
                let nl = u32::from_be_bytes(take(r)?) as usize;
                if nl == 0 || nl > MAX_NAME {
                    bail!(tr!("the archive is corrupted", "архив повреждён"));
                }
                let mut nb = vec![0u8; nl];
                r.read_exact(&mut nb).map_err(corrupted)?;
                let name = String::from_utf8(nb).context(tr!("the archive is corrupted", "архив повреждён"))?;
                let size = u64::from_be_bytes(take(r)?);
                let mut w = open_out(&name)?;
                let (n, h) = copy_hash(&mut (&mut *r).take(size), &mut w).map_err(corrupted)?;
                w.flush()?;
                drop(w);
                let stored: [u8; 32] = take(r)?;
                if n != size || hex::decode(&h)? != stored {
                    bail!(tr!(
                        "{name}: content does not match its hash: the archive was modified",
                        "{name}: содержимое не совпадает с хешем — архив изменён"
                    ));
                }
                trailer.update(
                    [
                        &(nl as u32).to_be_bytes()[..],
                        name.as_bytes(),
                        &size.to_be_bytes(),
                        &stored,
                    ]
                    .concat(),
                );
                count = count
                    .checked_add(1)
                    .context(tr!("too many files", "слишком много файлов"))?;
            }
            0 => {
                let declared = u32::from_be_bytes(take(r)?);
                let want: [u8; 32] = take(r)?;
                if declared != count || trailer.finalize()[..] != want {
                    bail!(tr!(
                        "the file list does not match: the archive was modified",
                        "состав файлов не совпадает — архив изменён"
                    ));
                }
                break;
            }
            _ => bail!(tr!("the archive is corrupted", "архив повреждён")),
        }
    }
    if r.read(&mut [0u8; 1]).map_err(corrupted)? != 0 {
        bail!(tr!(
            "unexpected data after the end of the archive: it was modified",
            "лишние данные после конца архива — архив изменён"
        ));
    }
    Ok(())
}

/// Открывает контейнер ZLOCK3 и прогоняет весь поток через `walk_payload`.
/// После разбора дочитывает запись до конца — так проверяется HMAC всего шифртекста.
fn read_container(
    za: &mut ZipArchive<File>,
    key: &str,
    open_out: impl FnMut(&str) -> Result<Box<dyn Write>>,
) -> Result<()> {
    if za.len() != 1 || za.by_index_raw(0)?.name()? != PAYLOAD {
        bail!(tr!(
            "unexpected entries in the container: the archive was modified",
            "в контейнере посторонние записи — архив изменён"
        ));
    }
    let mut entry = open_entry(za, 0, key)?;
    {
        let mut dec = DeflateDecoder::new(&mut entry);
        walk_payload(&mut dec, open_out)?;
    }
    io::copy(&mut entry, &mut io::sink()).map_err(|e| {
        anyhow::anyhow!(tr!(
            "decryption or authentication failed ({e})",
            "ошибка расшифровки или аутентификации ({e})"
        ))
    })?;
    Ok(())
}

fn unpack_v3(za: &mut ZipArchive<File>, key: &str, dest: &Path) -> Result<()> {
    // 1. Полная проверка до записи на диск: всё или ничего.
    let mut names: Vec<PathBuf> = Vec::new();
    let mut seen = HashSet::new();
    read_container(za, key, |name| {
        let rel = safe_rel(name)?;
        if !seen.insert(rel.to_string_lossy().to_lowercase()) {
            bail!(tr!(
                "entry {name:?} is duplicated: the archive was modified",
                "запись {name:?} повторяется — архив изменён"
            ));
        }
        names.push(rel);
        Ok(Box::new(io::sink()))
    })?;

    // 2. Запись: без перезаписи, без перехода по ссылкам; при ошибке созданное удаляется.
    fs::create_dir_all(dest)?;
    let root = dest.canonicalize()?;
    for rel in &names {
        let out = root.join(rel);
        if fs::symlink_metadata(&out).is_ok() {
            bail!(tr!(
                "{} already exists: extraction cancelled",
                "{} уже существует — распаковка отменена",
                out.display()
            ));
        }
    }
    let mut created: Vec<PathBuf> = Vec::new();
    let mut next = names.iter();
    let result = read_container(za, key, |_| {
        let out = root.join(
            next.next()
                .context(tr!("the archive is corrupted", "архив повреждён"))?,
        );
        if let Some(p) = out.parent() {
            fs::create_dir_all(p)?;
        }
        ensure_no_symlinks(&root, &out)?;
        let w = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .with_context(|| tr!("could not create {}", "не удалось создать {}", out.display()))?;
        created.push(out);
        Ok(Box::new(w))
    });
    if let Err(e) = result {
        for p in created.iter().rev() {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    Ok(())
}

type Manifest = HashMap<String, (u64, String)>;

fn open_entry<'a>(za: &'a mut ZipArchive<File>, i: usize, key: &str) -> Result<ZipFile<'a, File>> {
    if !za.by_index_raw(i)?.encrypted() {
        bail!(tr!(
            "unencrypted entry found: the archive was modified",
            "найдена незашифрованная запись — архив изменён"
        ));
    }
    match za.by_index_decrypt(i, key.as_bytes()) {
        Ok(f) => Ok(f),
        Err(ZipError::InvalidPassword) => bail!(tr!(
            "access denied: wrong password, phrase or key, or different hardware",
            "доступ запрещён: неверный пароль/фраза/ключ или другое железо"
        )),
        Err(e) => Err(e.into()),
    }
}

fn read_manifest(za: &mut ZipArchive<File>, key: &str) -> Result<Manifest> {
    let idx = za.index_for_name(MANIFEST).context(tr!(
        "manifest is missing: the archive is corrupted",
        "нет манифеста — архив повреждён"
    ))?;
    let mut s = String::new();
    open_entry(za, idx, key)?
        .take(64 << 20)
        .read_to_string(&mut s)
        .context(tr!(
            "the manifest is corrupted or was replaced",
            "манифест повреждён или подменён"
        ))?;
    let mut lines = s.lines();
    if lines.next() != Some(MANIFEST_V) {
        bail!(tr!("unknown manifest version", "неизвестная версия манифеста"));
    }
    let mut m = Manifest::new();
    for l in lines {
        let mut it = l.splitn(3, ' ');
        let (Some(h), Some(sz), Some(name)) = (it.next(), it.next(), it.next()) else {
            bail!(tr!("the manifest is corrupted", "манифест повреждён"))
        };
        if h.len() != 64 || m.insert(name.to_string(), (sz.parse()?, h.to_string())).is_some() {
            bail!(tr!("the manifest is corrupted", "манифест повреждён"));
        }
    }
    Ok(m)
}

/// Безопасный относительный путь: никаких абсолютных путей, `..`, `\`, `:` (ADS/диски Windows).
pub(crate) fn safe_rel(name: &str) -> Result<PathBuf> {
    let mut p = PathBuf::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains(['\\', ':', '\0']) {
            bail!(tr!(
                "unsafe name in archive: {name:?}",
                "небезопасное имя в архиве: {name:?}"
            ));
        }
        p.push(part);
    }
    if p.components().any(|c| !matches!(c, Component::Normal(_))) {
        bail!(tr!(
            "unsafe name in archive: {name:?}",
            "небезопасное имя в архиве: {name:?}"
        ));
    }
    Ok(p)
}

pub(crate) fn ensure_no_symlinks(root: &Path, target: &Path) -> Result<()> {
    let mut cur = target.parent();
    while let Some(p) = cur {
        if p == root {
            return Ok(());
        }
        if fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            bail!(tr!(
                "the destination path contains a symbolic link: {}",
                "в пути назначения есть символическая ссылка: {}",
                p.display()
            ));
        }
        cur = p.parent();
    }
    bail!(tr!(
        "path is outside the destination folder: {}",
        "путь вне папки назначения: {}",
        target.display()
    ))
}

fn verify_entry<W: Write>(za: &mut ZipArchive<File>, i: usize, key: &str, m: &Manifest, w: &mut W) -> Result<()> {
    let mut f = open_entry(za, i, key)?;
    let name = f.name()?.to_string();
    let (size, hash) = m
        .get(&name)
        .context(tr!("entry is not listed in the manifest", "запись вне манифеста"))?;
    let (n, h) = copy_hash(&mut (&mut f).take(size + 1), w).with_context(|| {
        tr!(
            "{name}: decryption or authentication failed",
            "{name}: ошибка расшифровки или аутентификации"
        )
    })?;
    if n != *size || h != *hash {
        bail!(tr!(
            "{name}: content does not match the manifest: the archive was modified",
            "{name}: содержимое не совпадает с манифестом — архив изменён"
        ));
    }
    Ok(())
}

/// Учётные данные для открытия архива (всё необязательное — нужное определяет заголовок).
#[derive(Default)]
pub struct Credentials {
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub key_path: Option<PathBuf>,
    pub key_password: Option<Zeroizing<String>>,
    /// Сверить SHA-256 архива до распаковки: хеш, путь к `.sha256` или пустая строка — файл рядом с архивом.
    /// `None` — не проверять (по умолчанию).
    pub sha256: Option<String>,
}

pub fn unpack_with_credentials(archive: &Path, dest: &Path, c: Credentials) -> Result<()> {
    // По желанию пользователя: сверка SHA-256 архива ДО любого разбора и записи.
    if let Some(expected) = &c.sha256 {
        formats::verify_sha256(archive, Some(expected))?;
    }
    let kind = detect(archive)?;
    if let Kind::V4 = kind {
        // GUI и CLI без расширенных параметров: пароль, фраза и ключ получателя
        let secrets = crate::v4::secrets_from(
            false,
            false,
            None,
            c.phrase.as_ref().map(|s| s.as_str()),
            c.password.as_ref().map(|s| s.as_str()),
            None,
        )?;
        crate::v4::unpack(
            archive,
            dest,
            &crate::v4::Creds4 {
                secrets,
                key_path: c.key_path.clone(),
                key_password: c.key_password.clone(),
                ..Default::default()
            },
            &[],
        )?;
        return Ok(());
    }
    if let Kind::Foreign { format, .. } = &kind {
        return formats::unpack_foreign(archive, *format, dest, c.password.as_ref().map(|p| p.as_str()));
    }
    if let Kind::Plain { encrypted } = kind {
        let pw = c.password.as_ref().map(|p| p.as_bytes());
        if encrypted && pw.is_none() {
            bail!(tr!(
                "the ZIP archive is password-protected: enter the password",
                "ZIP-архив защищён паролем — введите пароль"
            ));
        }
        return unpack_plain(archive, dest, pw);
    }
    unpack_with(archive, dest, |h| {
        let mut s = kdf::build_secrets(
            h.f,
            false,
            None,
            c.phrase.as_ref().map(|s| s.as_str()),
            c.password.as_ref().map(|s| s.as_str()),
        )?;
        if h.f.pq {
            let kp = c.key_path.as_ref().context(tr!(
                "the archive is encrypted to a key: provide the secret key file",
                "архив зашифрован на ключ — укажите файл секретного ключа"
            ))?;
            let pw = c.key_password.as_ref().context(tr!(
                "secret key password is missing",
                "не задан пароль секретного ключа"
            ))?;
            let sk = pq::load_secret(&fs::read(kp)?, pw)?;
            if Some(sk.public.id()) != h.rid {
                bail!(tr!(
                    "the archive is encrypted to a different key (ID {})",
                    "архив зашифрован на другой ключ (ID {})",
                    h.rid.as_deref().unwrap_or("?")
                ));
            }
            s.pq = Some(pq::decapsulate(&sk, h.capsule.as_deref().unwrap_or_default())?);
        }
        Ok(s)
    })
}

pub fn read_header(archive: &Path) -> Result<Header> {
    let za = ZipArchive::new(File::open(archive)?)?;
    Header::parse(std::str::from_utf8(za.comment()).context(tr!("not a zlock archive", "это не архив zlock"))?)
}

pub fn unpack_with(archive: &Path, dest: &Path, secrets: impl FnOnce(&Header) -> Result<Secrets>) -> Result<()> {
    let mut za = ZipArchive::new(File::open(archive)?)?;
    let comment = std::str::from_utf8(za.comment())
        .context(tr!("not a zlock archive", "это не архив zlock"))?
        .to_owned();
    let h = Header::parse(&comment)?;
    let key = kdf::derive_key(&comment, &secrets(&h)?, &h.salt, h.kdf)?;
    if h.version >= 3 {
        return unpack_v3(&mut za, &key, dest);
    }
    let manifest = read_manifest(&mut za, &key)?;

    // 1. Структура: каждая запись есть в манифесте, и наоборот.
    let mut names = HashSet::new();
    let mut entries = Vec::new();
    for i in 0..za.len() {
        let name = za.by_index_raw(i)?.name()?.to_string();
        if name == MANIFEST {
            continue;
        }
        if !manifest.contains_key(&name) || !names.insert(name.clone()) {
            bail!(tr!(
                "entry {name:?} is unlisted or duplicated: the archive was modified",
                "запись {name:?} не из манифеста или повторяется — архив изменён"
            ));
        }
        entries.push((i, safe_rel(&name)?));
    }
    if names.len() != manifest.len() {
        bail!(tr!(
            "files listed in the manifest are missing: the archive was modified",
            "в архиве не хватает файлов из манифеста — архив изменён"
        ));
    }

    // 2. Полная проверка до записи на диск: всё или ничего.
    for (i, _) in &entries {
        verify_entry(&mut za, *i, &key, &manifest, &mut io::sink())?;
    }

    // 3. Запись: без перезаписи, без перехода по ссылкам.
    fs::create_dir_all(dest)?;
    let root = dest.canonicalize()?;
    for (_, rel) in &entries {
        let out = root.join(rel);
        if fs::symlink_metadata(&out).is_ok() {
            bail!(tr!(
                "{} already exists: extraction cancelled",
                "{} уже существует — распаковка отменена",
                out.display()
            ));
        }
    }
    for (i, rel) in &entries {
        let out = root.join(rel);
        if let Some(p) = out.parent() {
            fs::create_dir_all(p)?;
        }
        ensure_no_symlinks(&root, &out)?;
        let mut w = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .with_context(|| tr!("could not create {}", "не удалось создать {}", out.display()))?;
        if let Err(e) = verify_entry(&mut za, *i, &key, &manifest, &mut w) {
            drop(w);
            let _ = fs::remove_file(&out);
            return Err(e);
        }
    }
    Ok(())
}

// ---------- обычные ZIP (любые методы сжатия, ZipCrypto и WinZip AES) ----------

/// Имена, которые Windows трактует особо: устройства (CON, NUL, COM1…), завершающие точка/пробел
/// (молча отбрасываются и дают коллизии), символы `<>"|?*` и управляющие. Проверяется при распаковке на Windows.
pub(crate) fn windows_unfriendly(part: &str) -> bool {
    if part.ends_with('.') || part.ends_with(' ') || part.chars().any(|c| c.is_control() || "<>\"|?*".contains(c)) {
        return true;
    }
    let stem = part.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// Безопасный путь для обычного ZIP. Старые утилиты Windows пишут `\` — приводим к `/`;
/// пустые части и `.` пропускаются, а `..`, абсолютные пути и `:` отвергаются.
pub(crate) fn plain_rel(name: &str) -> Result<PathBuf> {
    let unsafe_name = || {
        anyhow::anyhow!(tr!(
            "unsafe name in archive: {name:?}",
            "небезопасное имя в архиве: {name:?}"
        ))
    };
    let name = name.replace('\\', "/");
    if name.starts_with('/') {
        return Err(unsafe_name());
    }
    let mut p = PathBuf::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(unsafe_name()),
            _ if part.contains([':', '\0']) => return Err(unsafe_name()),
            _ if cfg!(windows) && windows_unfriendly(part) => return Err(unsafe_name()),
            _ => p.push(part),
        }
    }
    if p.as_os_str().is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(unsafe_name());
    }
    Ok(p)
}

fn open_plain<'a>(za: &'a mut ZipArchive<File>, i: usize, pw: Option<&[u8]>) -> Result<ZipFile<'a, File>> {
    if za.by_index_raw(i)?.encrypted() {
        let pw = pw.context(tr!(
            "the ZIP archive is password-protected: enter the password",
            "ZIP-архив защищён паролем — введите пароль"
        ))?;
        match za.by_index_decrypt(i, pw) {
            Ok(f) => Ok(f),
            Err(ZipError::InvalidPassword) => bail!(tr!("wrong password", "неверный пароль")),
            Err(e) => Err(e.into()),
        }
    } else {
        Ok(za.by_index(i)?)
    }
}

struct PlainEntry {
    index: usize,
    rel: PathBuf,
    is_dir: bool,
    name: String,
    size: u64,
    encrypted: bool,
}

/// Распаковка обычного ZIP: сначала читается и проверяется (CRC / HMAC) весь архив,
/// затем пишутся файлы — без перезаписи, без `..` и ссылок; при ошибке созданное удаляется.
fn unpack_plain(archive: &Path, dest: &Path, pw: Option<&[u8]>) -> Result<()> {
    let mut za = ZipArchive::new(File::open(archive)?)?;

    // 1. Структура и имена.
    let mut entries = Vec::new();
    let mut files = HashSet::new();
    for i in 0..za.len() {
        let (name, is_dir, is_link, size, encrypted) = {
            let f = za.by_index_raw(i)?;
            (
                f.name()?.into_owned(),
                f.is_dir(),
                f.is_symlink(),
                f.size(),
                f.encrypted(),
            )
        };
        if is_link {
            eprintln!(
                "{}",
                tr!(
                    "⚠ symbolic link skipped: {}",
                    "⚠ символическая ссылка пропущена: {}",
                    name
                )
            );
            continue;
        }
        let rel = match plain_rel(&name) {
            Ok(r) => r,
            Err(_) if is_dir && name.trim_matches(['/', '\\', '.']).is_empty() => continue, // запись "./"
            Err(e) => return Err(e),
        };
        if !is_dir && !files.insert(rel.to_string_lossy().to_lowercase()) {
            bail!(tr!(
                "entry {name:?} is duplicated in the archive",
                "запись {name:?} повторяется в архиве"
            ));
        }
        entries.push(PlainEntry {
            index: i,
            rel,
            is_dir,
            name,
            size,
            encrypted,
        });
    }
    if entries.is_empty() {
        bail!(tr!("the archive is empty", "архив пуст"));
    }

    // 2. Полная проверка до записи на диск: всё или ничего.
    for e in entries.iter().filter(|e| !e.is_dir) {
        verify_plain(&mut za, e, pw, &mut io::sink())?;
    }

    // 3. Запись.
    fs::create_dir_all(dest)?;
    let root = dest.canonicalize()?;
    for e in entries.iter().filter(|e| !e.is_dir) {
        let out = root.join(&e.rel);
        if fs::symlink_metadata(&out).is_ok() {
            bail!(tr!(
                "{} already exists: extraction cancelled",
                "{} уже существует — распаковка отменена",
                out.display()
            ));
        }
    }
    let mut created: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<()> {
        for e in &entries {
            let out = root.join(&e.rel);
            if e.is_dir {
                ensure_no_symlinks(&root, &out.join("_"))?;
                fs::create_dir_all(&out)?;
                continue;
            }
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)?;
            }
            ensure_no_symlinks(&root, &out)?;
            let mut w = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .with_context(|| tr!("could not create {}", "не удалось создать {}", out.display()))?;
            created.push(out);
            verify_plain(&mut za, e, pw, &mut w)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for p in created.iter().rev() {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    Ok(())
}

fn verify_plain<W: Write>(za: &mut ZipArchive<File>, e: &PlainEntry, pw: Option<&[u8]>, w: &mut W) -> Result<()> {
    let mut f = open_plain(za, e.index, pw).with_context(|| e.name.clone())?;
    let name = &e.name;
    let (n, _) = copy_hash(&mut (&mut f).take(e.size + 1), w).map_err(|err| {
        if e.encrypted {
            anyhow::anyhow!(tr!(
                "{name}: could not read the data: wrong password or damaged archive ({err})",
                "{name}: не удалось прочитать данные — неверный пароль или повреждённый архив ({err})"
            ))
        } else {
            anyhow::anyhow!(tr!(
                "{name}: could not read the data: {err}",
                "{name}: не удалось прочитать данные: {err}"
            ))
        }
    })?;
    if n != e.size {
        bail!(tr!(
            "{name}: size does not match the archive header",
            "{name}: размер не совпадает с заголовком архива"
        ));
    }
    Ok(())
}

pub struct Info {
    pub format: String,
    pub factors: String,
    pub kdf: String,
    pub pq_id: Option<String>,
    pub entries: Vec<String>,
    /// true — обычный ZIP (не архив zlock): проверяется только CRC, манифеста нет.
    pub generic: bool,
    /// true — имена, размеры и число файлов зашифрованы (ZLOCK3): список доступен только после распаковки.
    pub hidden: bool,
}

pub fn describe(archive: &Path) -> Result<Info> {
    let kind = detect(archive)?;
    if let Kind::V4 = kind {
        let s = crate::v4::summary(archive)?;
        let mut parts = vec![s.mode.clone()];
        if let Some((k, n)) = s.threshold {
            parts.push(format!("{k} of {n}"));
        }
        if !s.recipients.is_empty() {
            parts.push(format!("{} recipient(s)", s.recipients.len()));
        }
        if s.compressed {
            parts.push("zstd".into());
        }
        if s.padded {
            parts.push(tr!("padded size", "размер выровнен"));
        }
        if s.signed {
            parts.push(tr!("signed (ML-DSA-65)", "подписан (ML-DSA-65)"));
        }
        return Ok(Info {
            format: tr!(
                "ZLOCK4 (XChaCha20-Poly1305 segments {} KiB: {}; names, sizes and file count are hidden)",
                "ZLOCK4 (сегменты XChaCha20-Poly1305 по {} КиБ: {}; имена, размеры и число файлов скрыты)",
                s.segment_kib,
                parts.join(", ")
            ),
            // теги, понятные GUI: hw, phrase, password, pq (keyfile — только в CLI)
            factors: s
                .factors
                .split(',')
                .filter(|f| !f.is_empty())
                .chain((!s.recipients.is_empty()).then_some("pq"))
                .collect::<Vec<_>>()
                .join(","),
            kdf: tr!(
                "Argon2id: m={} KiB, t={}, p={}",
                "Argon2id: m={} КиБ, t={}, p={}",
                s.kdf.m_kib,
                s.kdf.t,
                s.kdf.p
            ),
            pq_id: (!s.recipients.is_empty()).then(|| s.recipients.join(", ")),
            entries: Vec::new(),
            generic: false,
            hidden: true,
        });
    }
    if let Kind::Foreign { format, encrypted } = kind {
        let i = formats::inspect(archive, format)?;
        return Ok(Info {
            format: tr!(
                "{} (not created by zlock: {})",
                "{} (создан не zlock: {})",
                format.label(),
                if encrypted {
                    tr!("password-protected", "защищён паролем")
                } else {
                    tr!("not encrypted", "без шифрования")
                }
            ),
            factors: if encrypted { "password".into() } else { String::new() },
            kdf: String::new(),
            pq_id: None,
            entries: i.entries,
            generic: true,
            hidden: i.hidden,
        });
    }
    let mut za = ZipArchive::new(File::open(archive)?)?;
    let mut entries = Vec::new();
    for i in 0..za.len() {
        let n = za.by_index_raw(i)?.name()?.to_string();
        if n != MANIFEST {
            entries.push(n);
        }
    }
    Ok(match kind {
        Kind::Zlock(h) => Info {
            format: if h.version >= 3 {
                tr!(
                    "ZLOCK{} (AES-256 container: names, sizes and file count are hidden, SHA-256)",
                    "ZLOCK{} (контейнер AES-256: имена, размеры и число файлов скрыты, SHA-256)",
                    h.version
                )
            } else {
                tr!(
                    "ZLOCK{} (ZIP + AES-256, SHA-256 manifest, file names are visible)",
                    "ZLOCK{} (ZIP + AES-256, манифест SHA-256, имена файлов видны)",
                    h.version
                )
            },
            factors: h.f.to_tag(),
            kdf: tr!(
                "Argon2id: m={} KiB, t={}, p={}",
                "Argon2id: m={} КиБ, t={}, p={}",
                h.kdf.m_kib,
                h.kdf.t,
                h.kdf.p
            ),
            pq_id: h.rid,
            hidden: h.version >= 3,
            entries: if h.version >= 3 { Vec::new() } else { entries },
            generic: false,
        },
        Kind::Foreign { .. } | Kind::V4 => unreachable!("handled above"),
        Kind::Plain { encrypted } => Info {
            format: tr!(
                "ZIP (standard archive, not created by zlock: integrity is checked by CRC only)",
                "ZIP (обычный архив, не создан zlock: целостность проверяется только по CRC)"
            ),
            factors: if encrypted { "password".into() } else { String::new() },
            kdf: String::new(),
            pq_id: None,
            entries,
            generic: true,
            hidden: false,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zlock-test-{tag}-{}", OsRng.next_u64()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn pw(p: &str) -> Secrets {
        Secrets {
            password: Some(Zeroizing::new(p.into())),
            ..Default::default()
        }
    }

    fn fixture(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmpdir(tag);
        fs::create_dir_all(d.join("data/sub")).unwrap();
        fs::write(d.join("data/a.txt"), "hello").unwrap();
        fs::write(d.join("data/sub/b.txt"), "world").unwrap();
        (d.join("data"), d.join("x.zip"))
    }

    const PW: Factors = Factors {
        hw: false,
        phrase: false,
        password: true,
        pq: false,
    };

    #[test]
    fn roundtrip_password() {
        let (data, zip) = fixture("rt");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let out = zip.with_file_name("out");
        unpack_with(&zip, &out, |_| Ok(pw("password1"))).unwrap();
        assert_eq!(fs::read_to_string(out.join("data/sub/b.txt")).unwrap(), "world");
        // повторная распаковка не перезаписывает файлы
        assert!(unpack_with(&zip, &out, |_| Ok(pw("password1"))).is_err());
    }

    #[test]
    fn wrong_password_writes_nothing() {
        let (data, zip) = fixture("wp");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let out = zip.with_file_name("out");
        assert!(unpack_with(&zip, &out, |_| Ok(pw("password2"))).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn roundtrip_post_quantum() {
        let (data, zip) = fixture("pq");
        let (_, kb) = pq::keygen("keypassword").unwrap();
        let f = Factors {
            pq: true,
            ..Default::default()
        };
        pack_with(&[data], &zip, f, Secrets::default(), Some(&kb.public)).unwrap();
        let out = zip.with_file_name("out");
        let cap = {
            let za = ZipArchive::new(File::open(&zip).unwrap()).unwrap();
            Header::parse(std::str::from_utf8(za.comment()).unwrap())
                .unwrap()
                .capsule
                .unwrap()
        };
        let ss = pq::decapsulate(&kb, &cap).unwrap();
        unpack_with(&zip, &out, |_| {
            Ok(Secrets {
                pq: Some(ss),
                ..Default::default()
            })
        })
        .unwrap();
        assert_eq!(fs::read_to_string(out.join("data/a.txt")).unwrap(), "hello");
    }

    #[test]
    fn injected_plaintext_entry_is_rejected() {
        let (data, zip) = fixture("inj");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let mut w = ZipWriter::new_append(OpenOptions::new().read(true).write(true).open(&zip).unwrap()).unwrap();
        w.start_file("data/evil.sh", FileOptions::<()>::default()).unwrap();
        w.write_all(b"rm -rf ~").unwrap();
        w.finish().unwrap();
        let out = zip.with_file_name("out");
        assert!(unpack_with(&zip, &out, |_| Ok(pw("password1"))).is_err());
        assert!(!out.join("data/evil.sh").exists());
    }

    #[test]
    fn header_tampering_breaks_key() {
        let (data, zip) = fixture("hdr");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let mut bytes = fs::read(&zip).unwrap();
        let pos = bytes.windows(9).position(|w| w == b"a=65536,3").unwrap();
        bytes[pos + 2..pos + 7].copy_from_slice(b"32768"); // ослабляем KDF
        fs::write(&zip, bytes).unwrap();
        assert!(unpack_with(&zip, &zip.with_file_name("out"), |_| Ok(pw("password1"))).is_err());
    }

    #[test]
    fn unsafe_names_rejected() {
        for n in ["../x", "/etc/passwd", "a/../../b", "C:/x", "a\\..\\b", "a//b", "a/./b"] {
            assert!(safe_rel(n).is_err(), "{n}");
        }
        assert!(safe_rel("dir/file.txt").is_ok());
    }

    // ---------- расширение .zlock ----------

    #[test]
    fn windows_special_names_are_flagged() {
        for bad in [
            "con", "NUL.txt", "Aux", "com1", "LPT9.log", "a.", "a ", "a|b", "q?", "x\u{1}y", "CONIN$",
        ] {
            assert!(windows_unfriendly(bad), "{bad:?}");
        }
        for ok in ["console", "report.txt", "com10", "comma", "nul_file", ".hidden", "a.b"] {
            assert!(!windows_unfriendly(ok), "{ok:?}");
        }
    }

    #[test]
    fn extension_is_normalised() {
        let f = |s: &str| archive_path(Path::new(s)).to_string_lossy().replace('\\', "/");
        assert_eq!(f("a.zlock"), "a.zlock");
        assert_eq!(f("a.ZLOCK"), "a.ZLOCK");
        assert_eq!(f("a.zip"), "a.zlock");
        assert_eq!(f("a.ZIP"), "a.zlock");
        assert_eq!(f("a"), "a.zlock");
        assert_eq!(f("report.pdf"), "report.pdf.zlock");
        assert_eq!(f("dir/b.tar.gz"), "dir/b.zlock"); // известное расширение архива заменяется
        assert_eq!(f("dir/b.7z"), "dir/b.zlock");
    }

    #[test]
    fn pack_returns_zlock_path_and_roundtrips() {
        let (data, zip) = fixture("ext");
        let made = pack(PackOpts {
            inputs: vec![data],
            output: zip.clone(), // x.zip
            factors: PW,
            phrase: None,
            password: Some(Zeroizing::new("password1".into())),
            recipient: None,
            for_hwid: None,
            allow_weak: false,
            force: false,
            format: Format::Zlock,
            sha256: false,
        })
        .unwrap();
        assert_eq!(made, zip.with_extension("zlock"));
        assert!(made.exists() && !zip.exists());
        assert!(matches!(detect(&made).unwrap(), Kind::Zlock(_)));
        let out = zip.with_file_name("out");
        unpack_with_credentials(
            &made,
            &out,
            Credentials {
                password: Some(Zeroizing::new("password1".into())),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fs::read_to_string(out.join("data/a.txt")).unwrap(), "hello");
    }

    #[test]
    fn zlock_file_without_header_is_rejected() {
        // обычный ZIP, переименованный в .zlock, не должен молча распаковаться как обычный
        let d = tmpdir("down");
        let fake = d.join("evil.zlock");
        write_plain(&fake, &[("pwn.txt", b"x")], CompressionMethod::Stored, None);
        assert!(detect(&fake).is_err());
        assert!(describe(&fake).is_err());
        let r = unpack_with_credentials(&fake, &d.join("out"), Credentials::default());
        assert!(r.is_err() && !d.join("out").exists());
    }

    // ---------- обычные ZIP ----------

    fn write_plain(path: &Path, files: &[(&str, &[u8])], m: CompressionMethod, pw: Option<&str>) {
        let mut z = ZipWriter::new(File::create(path).unwrap());
        for (name, body) in files {
            let mut o: FileOptions<()> = FileOptions::default().compression_method(m);
            if let Some(p) = pw {
                o = o.with_aes_encryption(AesMode::Aes256, p);
            }
            z.start_file(*name, o).unwrap();
            z.write_all(body).unwrap();
        }
        z.finish().unwrap();
    }

    fn plain_creds(pw: Option<&str>) -> Credentials {
        Credentials {
            password: pw.map(|p| Zeroizing::new(p.into())),
            ..Default::default()
        }
    }

    #[test]
    fn plain_zip_all_writable_methods() {
        let body = "zlock ".repeat(2000);
        for (tag, m) in [
            ("stored", CompressionMethod::Stored),
            ("deflate", CompressionMethod::Deflated),
            ("bzip2", CompressionMethod::Bzip2),
            ("zstd", CompressionMethod::Zstd),
        ] {
            let d = tmpdir(tag);
            let z = d.join("a.zip");
            write_plain(&z, &[("dir/one.txt", body.as_bytes()), ("two.txt", b"2")], m, None);
            assert!(matches!(detect(&z).unwrap(), Kind::Plain { encrypted: false }), "{tag}");
            let i = describe(&z).unwrap();
            assert!(i.generic && i.factors.is_empty() && i.entries.len() == 2, "{tag}");
            unpack_with_credentials(&z, &d.join("out"), plain_creds(None)).unwrap();
            assert_eq!(fs::read_to_string(d.join("out/dir/one.txt")).unwrap(), body, "{tag}");
            assert_eq!(fs::read_to_string(d.join("out/two.txt")).unwrap(), "2", "{tag}");
        }
    }

    #[test]
    fn plain_zip_aes_password() {
        let d = tmpdir("paes");
        let z = d.join("a.zip");
        write_plain(
            &z,
            &[("s.txt", b"secret")],
            CompressionMethod::Deflated,
            Some("hunter22"),
        );
        assert!(matches!(detect(&z).unwrap(), Kind::Plain { encrypted: true }));
        assert_eq!(describe(&z).unwrap().factors, "password");
        // без пароля и с неверным паролем — ошибка, ничего не записано
        assert!(unpack_with_credentials(&z, &d.join("o1"), plain_creds(None)).is_err());
        assert!(unpack_with_credentials(&z, &d.join("o2"), plain_creds(Some("nope"))).is_err());
        assert!(!d.join("o1").exists() && !d.join("o2").exists());
        unpack_with_credentials(&z, &d.join("ok"), plain_creds(Some("hunter22"))).unwrap();
        assert_eq!(fs::read_to_string(d.join("ok/s.txt")).unwrap(), "secret");
    }

    #[test]
    fn plain_zip_directories_and_windows_separators() {
        let d = tmpdir("pdir");
        let z = d.join("a.zip");
        let mut w = ZipWriter::new(File::create(&z).unwrap());
        w.add_directory("empty/", FileOptions::<()>::default()).unwrap();
        w.start_file("win\\sub\\f.txt", FileOptions::<()>::default()).unwrap();
        w.write_all(b"w").unwrap();
        w.start_file("./dot.txt", FileOptions::<()>::default()).unwrap();
        w.write_all(b"d").unwrap();
        w.finish().unwrap();
        unpack_with_credentials(&z, &d.join("out"), plain_creds(None)).unwrap();
        assert!(d.join("out/empty").is_dir());
        assert_eq!(fs::read_to_string(d.join("out/win/sub/f.txt")).unwrap(), "w");
        assert_eq!(fs::read_to_string(d.join("out/dot.txt")).unwrap(), "d");
    }

    #[test]
    fn plain_zip_unsafe_entries_write_nothing() {
        for bad in [
            "../evil.txt",
            "a/../../evil.txt",
            "/etc/evil",
            "C:/evil.txt",
            "a\\..\\..\\evil",
        ] {
            let d = tmpdir("pbad");
            let z = d.join("a.zip");
            write_plain(&z, &[("ok.txt", b"1"), (bad, b"x")], CompressionMethod::Stored, None);
            let out = d.join("out");
            assert!(unpack_with_credentials(&z, &out, plain_creds(None)).is_err(), "{bad}");
            assert!(!out.exists() && !d.join("evil.txt").exists(), "{bad}");
        }
    }

    #[test]
    fn plain_zip_never_overwrites_and_rolls_back() {
        let d = tmpdir("pover");
        let z = d.join("a.zip");
        write_plain(
            &z,
            &[("a.txt", b"new"), ("b.txt", b"new")],
            CompressionMethod::Stored,
            None,
        );
        let out = d.join("out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("b.txt"), "old").unwrap();
        assert!(unpack_with_credentials(&z, &out, plain_creds(None)).is_err());
        assert_eq!(fs::read_to_string(out.join("b.txt")).unwrap(), "old");
        assert!(!out.join("a.txt").exists());
    }

    #[test]
    fn plain_zip_duplicate_names_rejected() {
        let d = tmpdir("pdup");
        let z = d.join("a.zip");
        write_plain(&z, &[("A.txt", b"1"), ("a.txt", b"2")], CompressionMethod::Stored, None);
        assert!(unpack_with_credentials(&z, &d.join("out"), plain_creds(None)).is_err());
        assert!(!d.join("out").exists());
    }

    #[test]
    fn plain_zip_corruption_is_detected_before_writing() {
        let d = tmpdir("pcrc");
        let z = d.join("a.zip");
        write_plain(&z, &[("a.txt", b"hello world")], CompressionMethod::Stored, None);
        let mut b = fs::read(&z).unwrap();
        let pos = b.windows(11).position(|w| w == b"hello world").unwrap();
        b[pos] ^= 0xff; // портим данные, CRC не совпадёт
        fs::write(&z, b).unwrap();
        assert!(unpack_with_credentials(&z, &d.join("out"), plain_creds(None)).is_err());
        assert!(!d.join("out").exists());
    }

    // ---------- ZLOCK3: скрытые имена, размеры и число файлов ----------

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn v3_hides_names_sizes_and_count() {
        let d = tmpdir("hide");
        fs::create_dir_all(d.join("data/secret-folder")).unwrap();
        fs::write(d.join("data/passport-scan.txt"), "A".repeat(1234)).unwrap();
        fs::write(d.join("data/secret-folder/plan.txt"), "B".repeat(777)).unwrap();
        fs::write(d.join("data/third.bin"), "C".repeat(10)).unwrap();
        let zip = d.join("x.zlock");
        pack_with(&[d.join("data")], &zip, PW, pw("password1"), None).unwrap();

        // 1. снаружи ровно одна запись, а в файле нет ни имён, ни содержимого
        let za = ZipArchive::new(File::open(&zip).unwrap()).unwrap();
        assert_eq!(za.len(), 1);
        drop(za);
        let raw = fs::read(&zip).unwrap();
        for needle in ["passport-scan", "third.bin", "data/", ".zlock/manifest"] {
            assert!(!contains(&raw, needle.as_bytes()), "{needle}");
        }
        assert!(!contains(&raw, "secret-folder".as_bytes()) && !contains(&raw, "plan.txt".as_bytes()));
        assert!(!contains(&raw, "AAAAAAAAAAAAAAAA".as_bytes()));
        // 2. info ничего не раскрывает без пароля
        let i = describe(&zip).unwrap();
        assert!(i.hidden && i.entries.is_empty() && !i.generic);
        assert!(i.format.contains("ZLOCK3"));
        // 3. с паролем всё на месте
        let out = d.join("out");
        unpack_with(&zip, &out, |_| Ok(pw("password1"))).unwrap();
        assert_eq!(
            fs::read_to_string(out.join("data/secret-folder/plan.txt"))
                .unwrap()
                .len(),
            777
        );
        assert_eq!(fs::read_to_string(out.join("data/third.bin")).unwrap(), "C".repeat(10));
    }

    #[test]
    fn v3_any_modification_is_rejected_and_writes_nothing() {
        let (data, zip) = fixture("v3mod");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let orig = fs::read(&zip).unwrap();
        // портим по одному байту по всему зашифрованному телу записи (соль, проверка пароля, данные, HMAC)
        let (start, len) = {
            let mut za = ZipArchive::new(File::open(&zip).unwrap()).unwrap();
            let e = za.by_index_raw(0).unwrap();
            (e.data_start().unwrap() as usize, e.compressed_size() as usize)
        };
        for pos in (start..start + len).step_by((len / 12).max(1)) {
            let mut b = orig.clone();
            b[pos] ^= 0x01;
            fs::write(&zip, &b).unwrap();
            let out = zip.with_file_name(format!("out{pos}"));
            assert!(unpack_with(&zip, &out, |_| Ok(pw("password1"))).is_err(), "byte {pos}");
            assert!(!out.exists(), "byte {pos}");
        }
        fs::write(&zip, &orig).unwrap();
        unpack_with(&zip, &zip.with_file_name("fine"), |_| Ok(pw("password1"))).unwrap();
    }

    #[test]
    fn v3_truncation_and_wrong_password() {
        let (data, zip) = fixture("v3trunc");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let out = zip.with_file_name("out");
        assert!(unpack_with(&zip, &out, |_| Ok(pw("password2"))).is_err());
        assert!(!out.exists());
        let b = fs::read(&zip).unwrap();
        fs::write(&zip, &b[..b.len() - 40]).unwrap();
        assert!(unpack_with(&zip, &out, |_| Ok(pw("password1"))).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn v3_rejects_existing_files_without_overwriting() {
        let (data, zip) = fixture("v3over");
        pack_with(&[data], &zip, PW, pw("password1"), None).unwrap();
        let out = zip.with_file_name("out");
        fs::create_dir_all(out.join("data")).unwrap();
        fs::write(out.join("data/sub-marker"), "x").unwrap();
        fs::write(out.join("data/a.txt"), "old").unwrap();
        assert!(unpack_with(&zip, &out, |_| Ok(pw("password1"))).is_err());
        assert_eq!(fs::read_to_string(out.join("data/a.txt")).unwrap(), "old");
        assert!(!out.join("data/sub").exists());
    }

    #[test]
    fn v3_handles_empty_and_large_files() {
        let d = tmpdir("v3big");
        fs::create_dir_all(d.join("data")).unwrap();
        fs::write(d.join("data/empty"), "").unwrap();
        let big: Vec<u8> = (0..3_000_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        fs::write(d.join("data/big.bin"), &big).unwrap();
        let zip = d.join("x.zlock");
        pack_with(&[d.join("data")], &zip, PW, pw("password1"), None).unwrap();
        let out = d.join("out");
        unpack_with(&zip, &out, |_| Ok(pw("password1"))).unwrap();
        assert_eq!(fs::read(out.join("data/empty")).unwrap().len(), 0);
        assert_eq!(fs::read(out.join("data/big.bin")).unwrap(), big);
    }

    #[test]
    fn legacy_v2_archives_still_open() {
        let (data, zip) = fixture("v2");
        pack_impl(&[data], &zip, PW, pw("password1"), None, 2).unwrap();
        let i = describe(&zip).unwrap();
        assert!(!i.hidden && i.entries.len() == 2 && i.format.contains("ZLOCK2"));
        let out = zip.with_file_name("out");
        unpack_with(&zip, &out, |_| Ok(pw("password1"))).unwrap();
        assert_eq!(fs::read_to_string(out.join("data/sub/b.txt")).unwrap(), "world");
        // v2 → v3 не путаются: ключ привязан к заголовку
        let b = fs::read(&zip).unwrap();
        let pos = b.windows(6).position(|w| w == b"ZLOCK2").unwrap();
        let mut b2 = b.clone();
        b2[pos + 5] = b'3';
        fs::write(&zip, b2).unwrap();
        assert!(unpack_with(&zip, &zip.with_file_name("out2"), |_| Ok(pw("password1"))).is_err());
    }
}
