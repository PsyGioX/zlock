// zlock — упаковка, проверка и распаковка архивов
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Формат: обычный ZIP, каждая запись — WinZip AES-256 (AE-2).
// Комментарий архива — заголовок ZLOCK2 (входит в материал ключа).
// Последняя запись `.zlock/manifest` (тоже зашифрована) хранит SHA-256,
// размер и имя каждого файла: так аутентифицируются имена и состав архива,
// чего сам формат ZIP AES не делает.

use anyhow::{bail, Context, Result};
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

use crate::kdf::{self, Factors, KdfParams, Secrets};
use crate::pq;

const MAGIC: &str = "ZLOCK2";
const MANIFEST: &str = ".zlock/manifest";
const MANIFEST_V: &str = "zlock-manifest-v1";

#[derive(Debug)]
pub struct Header {
    pub f: Factors,
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub rid: Option<String>,
    pub capsule: Option<Vec<u8>>,
}

impl Header {
    fn encode(&self) -> String {
        let mut s = format!(
            "{MAGIC};f={};s={};a={}",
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
        match parts.next() {
            Some(MAGIC) => {}
            Some("ZLOCK1") => bail!("архив формата v1 — распакуйте его zlock 0.1"),
            _ => bail!("это не архив zlock"),
        }
        let mut kv = HashMap::new();
        for p in parts {
            let (k, v) = p.split_once('=').context("повреждённый заголовок")?;
            if !matches!(k, "f" | "s" | "a" | "r" | "k") || kv.insert(k, v).is_some() {
                bail!("повреждённый заголовок (поле {k})");
            }
        }
        let f = Factors::parse(kv.get("f").context("нет факторов")?)?;
        let salt = hex::decode(kv.get("s").context("нет соли")?)?;
        if salt.len() != 16 {
            bail!("неверная длина соли");
        }
        let kdf = KdfParams::parse(kv.get("a").context("нет параметров KDF")?)?;
        let rid = kv.get("r").map(|s| s.to_string());
        let capsule = kv.get("k").map(hex::decode).transpose()?;
        if f.pq != (rid.is_some() && capsule.is_some()) || capsule.as_ref().is_some_and(|c| c.len() != pq::CAPSULE_LEN)
        {
            bail!("заголовок не согласован с фактором pq");
        }
        Ok(Self {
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
}

fn copy_hash<R: Read, W: Write>(r: &mut R, w: &mut W) -> io::Result<(u64, String)> {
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

fn collect(inputs: &[PathBuf], skip: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for input in inputs {
        let abs = input
            .canonicalize()
            .with_context(|| format!("путь не найден: {}", input.display()))?;
        let base = abs.parent().map(Path::to_path_buf).unwrap_or_else(|| abs.clone());
        for e in WalkDir::new(&abs).follow_links(false) {
            let e = e?;
            if e.file_type().is_symlink() {
                eprintln!("⚠ символическая ссылка пропущена: {}", e.path().display());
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
                bail!("недопустимое имя файла: {name:?}");
            }
            if !seen.insert(name.clone()) {
                bail!("два входных файла дают одно имя в архиве: {name}");
            }
            out.push((e.path().to_path_buf(), name));
        }
    }
    if out.is_empty() {
        bail!("нет файлов для упаковки");
    }
    Ok(out)
}

pub fn pack(o: PackOpts) -> Result<()> {
    let f = o.factors;
    if !f.any() {
        bail!("укажите фактор: пароль, фразу, железо или ключ получателя");
    }
    if f.pq != o.recipient.is_some() {
        bail!("фактор pq и файл публичного ключа не согласованы");
    }
    if f.hw && !(f.phrase || f.password || f.pq) && !o.allow_weak {
        bail!("одиночная привязка к железу — слабая защита: HWID доступен любому локальному пользователю. Добавьте пароль, фразу или ключ получателя (либо явно разрешите слабую защиту)");
    }
    if o.output.exists() && !o.force {
        bail!("{} уже существует (разрешите перезапись)", o.output.display());
    }
    let recipient = o
        .recipient
        .as_ref()
        .map(|p| {
            fs::read_to_string(p)
                .with_context(|| format!("не прочитан {}", p.display()))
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
    pack_with(&o.inputs, &o.output, f, secrets, recipient.as_ref())
}

/// Пишет во временный файл и атомарно переименовывает: при ошибке не остаётся полуархива.
pub fn pack_with(
    inputs: &[PathBuf],
    output: &Path,
    f: Factors,
    mut secrets: Secrets,
    recipient: Option<&pq::PublicKeyBundle>,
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
        .with_context(|| format!("не удалось создать {}", tmp.display()))?;
    let result = (|| -> Result<()> {
        let mut skip = vec![tmp.canonicalize()?];
        if let Ok(p) = output.canonicalize() {
            skip.push(p);
        }
        let files = collect(inputs, &skip)?;
        let opts: FileOptions<()> = FileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .large_file(true)
            .with_aes_encryption(AesMode::Aes256, key.as_str());
        let mut zip = ZipWriter::new(file);
        zip.set_comment(header_str.clone())?;
        let mut manifest = format!("{MANIFEST_V}\n");
        for (path, name) in &files {
            zip.start_file(name.as_str(), opts)?;
            let (size, hash) = copy_hash(&mut File::open(path)?, &mut zip)?;
            manifest.push_str(&format!("{hash} {size} {name}\n"));
        }
        zip.start_file(MANIFEST, opts)?;
        zip.write_all(manifest.as_bytes())?;
        zip.finish()?.sync_all()?;
        Ok(())
    })();
    match result {
        Ok(()) => fs::rename(&tmp, output).context("не удалось переименовать временный архив"),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

type Manifest = HashMap<String, (u64, String)>;

fn open_entry<'a>(za: &'a mut ZipArchive<File>, i: usize, key: &str) -> Result<ZipFile<'a, File>> {
    if !za.by_index_raw(i)?.encrypted() {
        bail!("найдена незашифрованная запись — архив изменён");
    }
    match za.by_index_decrypt(i, key.as_bytes()) {
        Ok(f) => Ok(f),
        Err(ZipError::InvalidPassword) => bail!("доступ запрещён: неверный пароль/фраза/ключ или другое железо"),
        Err(e) => Err(e.into()),
    }
}

fn read_manifest(za: &mut ZipArchive<File>, key: &str) -> Result<Manifest> {
    let idx = za.index_for_name(MANIFEST).context("нет манифеста — архив повреждён")?;
    let mut s = String::new();
    open_entry(za, idx, key)?
        .take(64 << 20)
        .read_to_string(&mut s)
        .context("манифест повреждён или подменён")?;
    let mut lines = s.lines();
    if lines.next() != Some(MANIFEST_V) {
        bail!("неизвестная версия манифеста");
    }
    let mut m = Manifest::new();
    for l in lines {
        let mut it = l.splitn(3, ' ');
        let (Some(h), Some(sz), Some(name)) = (it.next(), it.next(), it.next()) else {
            bail!("манифест повреждён")
        };
        if h.len() != 64 || m.insert(name.to_string(), (sz.parse()?, h.to_string())).is_some() {
            bail!("манифест повреждён");
        }
    }
    Ok(m)
}

/// Безопасный относительный путь: никаких абсолютных путей, `..`, `\`, `:` (ADS/диски Windows).
fn safe_rel(name: &str) -> Result<PathBuf> {
    let mut p = PathBuf::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains(['\\', ':', '\0']) {
            bail!("небезопасное имя в архиве: {name:?}");
        }
        p.push(part);
    }
    if p.components().any(|c| !matches!(c, Component::Normal(_))) {
        bail!("небезопасное имя в архиве: {name:?}");
    }
    Ok(p)
}

fn ensure_no_symlinks(root: &Path, target: &Path) -> Result<()> {
    let mut cur = target.parent();
    while let Some(p) = cur {
        if p == root {
            return Ok(());
        }
        if fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            bail!("в пути назначения есть символическая ссылка: {}", p.display());
        }
        cur = p.parent();
    }
    bail!("путь вне папки назначения: {}", target.display())
}

fn verify_entry<W: Write>(za: &mut ZipArchive<File>, i: usize, key: &str, m: &Manifest, w: &mut W) -> Result<()> {
    let mut f = open_entry(za, i, key)?;
    let name = f.name()?.to_string();
    let (size, hash) = m.get(&name).context("запись вне манифеста")?;
    let (n, h) = copy_hash(&mut (&mut f).take(size + 1), w)
        .with_context(|| format!("{name}: ошибка расшифровки или аутентификации"))?;
    if n != *size || h != *hash {
        bail!("{name}: содержимое не совпадает с манифестом — архив изменён");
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
}

pub fn unpack_with_credentials(archive: &Path, dest: &Path, c: Credentials) -> Result<()> {
    unpack_with(archive, dest, |h| {
        let mut s = kdf::build_secrets(
            h.f,
            false,
            None,
            c.phrase.as_ref().map(|s| s.as_str()),
            c.password.as_ref().map(|s| s.as_str()),
        )?;
        if h.f.pq {
            let kp = c
                .key_path
                .as_ref()
                .context("архив зашифрован на ключ — укажите файл секретного ключа")?;
            let pw = c.key_password.as_ref().context("не задан пароль секретного ключа")?;
            let sk = pq::load_secret(&fs::read(kp)?, pw)?;
            if Some(sk.public.id()) != h.rid {
                bail!(
                    "архив зашифрован на другой ключ (ID {})",
                    h.rid.as_deref().unwrap_or("?")
                );
            }
            s.pq = Some(pq::decapsulate(&sk, h.capsule.as_deref().unwrap_or_default())?);
        }
        Ok(s)
    })
}

pub fn read_header(archive: &Path) -> Result<Header> {
    let za = ZipArchive::new(File::open(archive)?)?;
    Header::parse(std::str::from_utf8(za.comment()).context("это не архив zlock")?)
}

pub fn unpack_with(archive: &Path, dest: &Path, secrets: impl FnOnce(&Header) -> Result<Secrets>) -> Result<()> {
    let mut za = ZipArchive::new(File::open(archive)?)?;
    let comment = std::str::from_utf8(za.comment())
        .context("это не архив zlock")?
        .to_owned();
    let h = Header::parse(&comment)?;
    let key = kdf::derive_key(&comment, &secrets(&h)?, &h.salt, h.kdf)?;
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
            bail!("запись {name:?} не из манифеста или повторяется — архив изменён");
        }
        entries.push((i, safe_rel(&name)?));
    }
    if names.len() != manifest.len() {
        bail!("в архиве не хватает файлов из манифеста — архив изменён");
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
            bail!("{} уже существует — распаковка отменена", out.display());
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
            .with_context(|| format!("не удалось создать {}", out.display()))?;
        if let Err(e) = verify_entry(&mut za, *i, &key, &manifest, &mut w) {
            drop(w);
            let _ = fs::remove_file(&out);
            return Err(e);
        }
    }
    Ok(())
}

pub struct Info {
    pub format: String,
    pub factors: String,
    pub kdf: String,
    pub pq_id: Option<String>,
    pub entries: Vec<String>,
}

pub fn describe(archive: &Path) -> Result<Info> {
    let mut za = ZipArchive::new(File::open(archive)?)?;
    let h = Header::parse(std::str::from_utf8(za.comment()).context("это не архив zlock")?)?;
    let mut entries = Vec::new();
    for i in 0..za.len() {
        let n = za.by_index_raw(i)?.name()?.to_string();
        if n != MANIFEST {
            entries.push(n);
        }
    }
    Ok(Info {
        format: format!("{MAGIC} (ZIP + AES-256, манифест SHA-256)"),
        factors: h.f.to_tag(),
        kdf: format!("Argon2id: m={} КиБ, t={}, p={}", h.kdf.m_kib, h.kdf.t, h.kdf.p),
        pq_id: h.rid,
        entries,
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
}
