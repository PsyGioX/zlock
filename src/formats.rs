// zlock — форматы архивов: создание ZIP / 7z / tar.gz, чтение 7z / RAR / tar(.gz .bz2 .xz .zst),
// контрольная сумма SHA-256 архива (по желанию пользователя)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Чужие форматы распаковываются с теми же гарантиями, что и обычные ZIP:
// сначала целиком читается и проверяется архив, потом файлы пишутся на диск
// (без перезаписи, без `..`, абсолютных путей и ссылок), при ошибке созданное удаляется.

use crate::archive::{collect, ensure_no_symlinks, plain_rel};
use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use sevenz_rust2::encoder_options::AesEncoderOptions;
use sevenz_rust2::{ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderMethod, Password};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
#[cfg(test)]
use std::io::Write;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use zip::write::FileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

// ---------- форматы, которые умеет создавать zlock ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// Архив zlock (`.zlock`): все факторы, скрытые имена.
    #[default]
    Zlock,
    /// Обычный ZIP с паролем AES-256 — открывается в любых программах.
    Zip,
    /// 7z с паролем AES-256 и зашифрованными именами файлов.
    SevenZ,
    /// tar.gz без шифрования.
    TarGz,
}

impl Format {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_lowercase().trim_start_matches('.') {
            "" | "zlock" => Self::Zlock,
            "zip" => Self::Zip,
            "7z" | "7zip" => Self::SevenZ,
            "tar.gz" | "tgz" | "targz" => Self::TarGz,
            other => bail!(tr!(
                "unknown format {other:?}: use zlock, zip, 7z or tar.gz",
                "неизвестный формат {other:?}: доступны zlock, zip, 7z, tar.gz"
            )),
        })
    }

    pub fn ext(self) -> &'static str {
        match self {
            Self::Zlock => "zlock",
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::TarGz => "tar.gz",
        }
    }

    /// Умеет ли формат шифрование (tar.gz — нет).
    pub fn encrypts(self) -> bool {
        self != Self::TarGz
    }
}

const KNOWN_EXT: [&str; 5] = [".tar.gz", ".tgz", ".zlock", ".zip", ".7z"];

/// Путь создаваемого архива с расширением формата: `a.zip` → `a.zlock`, `a` → `a.7z`,
/// `report.pdf` → `report.pdf.zlock`. Расширение нужного формата остаётся как есть.
pub fn output_path(f: Format, p: &Path) -> PathBuf {
    let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return p.to_path_buf();
    };
    let lower = name.to_ascii_lowercase(); // ASCII: длина в байтах не меняется
    let want = format!(".{}", f.ext());
    if lower.ends_with(&want) {
        return p.to_path_buf();
    }
    let stem = KNOWN_EXT
        .iter()
        .find(|e| lower.ends_with(**e))
        .map_or(name.len(), |e| name.len() - e.len());
    p.with_file_name(format!("{}{want}", &name[..stem]))
}

/// Создаёт ZIP / 7z / tar.gz. Пишет во временный файл и атомарно переименовывает.
/// Пароль берётся как есть (без нормализации), чтобы архив открывался в других программах.
pub fn pack_standard(format: Format, inputs: &[PathBuf], output: &Path, password: Option<&str>) -> Result<()> {
    debug_assert!(format != Format::Zlock);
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
        match format {
            Format::Zip => write_zip(file, &files, password)?,
            Format::SevenZ => write_7z(file, &files, password)?,
            Format::TarGz => write_tar_gz(file, &files)?,
            Format::Zlock => unreachable!(),
        }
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

fn write_zip(file: File, files: &[(PathBuf, String)], password: Option<&str>) -> Result<()> {
    let mut zip = ZipWriter::new(file);
    let mut opts: FileOptions<()> = FileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(true);
    if let Some(pw) = password {
        opts = opts.with_aes_encryption(AesMode::Aes256, pw);
    }
    for (path, name) in files {
        zip.start_file(name.as_str(), opts)?;
        io::copy(&mut File::open(path)?, &mut zip)?;
    }
    zip.finish()?.sync_all()?;
    Ok(())
}

fn write_7z(file: File, files: &[(PathBuf, String)], password: Option<&str>) -> Result<()> {
    let mut w = ArchiveWriter::new(file).map_err(|e| anyhow!(e))?;
    if let Some(pw) = password {
        w.set_content_methods(vec![
            AesEncoderOptions::new(Password::new(pw)).into(),
            EncoderMethod::LZMA2.into(),
        ]);
        w.set_encrypt_header(true); // имена файлов тоже шифруются
    }
    for (path, name) in files {
        w.push_archive_entry(ArchiveEntry::from_path(path, name.clone()), Some(File::open(path)?))
            .map_err(|e| anyhow!(e))?;
    }
    w.finish()?.sync_all()?;
    Ok(())
}

fn write_tar_gz(file: File, files: &[(PathBuf, String)]) -> Result<()> {
    let mut b = tar::Builder::new(GzEncoder::new(file, Compression::default()));
    for (path, name) in files {
        let mut f = File::open(path)?;
        let meta = f.metadata()?;
        let mut h = tar::Header::new_gnu();
        // Deterministic: без uid/gid и имён владельца — в архив не попадают данные о пользователе
        h.set_metadata_in_mode(&meta, tar::HeaderMode::Deterministic);
        if let Ok(d) = meta.modified().map(|m| m.duration_since(UNIX_EPOCH)) {
            h.set_mtime(d.map(|d| d.as_secs()).unwrap_or(0));
        }
        b.append_data(&mut h, name, &mut f)?;
    }
    b.into_inner()?.finish()?.sync_all()?;
    Ok(())
}

// ---------- чужие форматы: определение ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarCodec {
    Plain,
    Gz,
    Bz2,
    Xz,
    Zst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Foreign {
    SevenZ,
    Rar,
    Tar(TarCodec),
}

impl Foreign {
    pub fn label(self) -> &'static str {
        match self {
            Self::SevenZ => "7z",
            Self::Rar => "RAR",
            Self::Tar(TarCodec::Plain) => "TAR",
            Self::Tar(TarCodec::Gz) => "TAR.GZ",
            Self::Tar(TarCodec::Bz2) => "TAR.BZ2",
            Self::Tar(TarCodec::Xz) => "TAR.XZ",
            Self::Tar(TarCodec::Zst) => "TAR.ZST",
        }
    }
}

/// Определяет формат по сигнатуре (расширение не важно). `None` — не 7z/RAR/tar (возможно, ZIP).
pub fn sniff(path: &Path) -> Result<Option<Foreign>> {
    let mut head = Vec::with_capacity(512);
    File::open(path)?.take(512).read_to_end(&mut head)?;
    let h = head.as_slice();
    Ok(if h.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        Some(Foreign::SevenZ)
    } else if h.starts_with(b"Rar!\x1a\x07") {
        Some(Foreign::Rar)
    } else if h.starts_with(&[0x1F, 0x8B]) {
        Some(Foreign::Tar(TarCodec::Gz))
    } else if h.starts_with(b"BZh") {
        Some(Foreign::Tar(TarCodec::Bz2))
    } else if h.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        Some(Foreign::Tar(TarCodec::Xz))
    } else if h.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some(Foreign::Tar(TarCodec::Zst))
    } else if h.len() >= 262 && &h[257..262] == b"ustar" {
        Some(Foreign::Tar(TarCodec::Plain))
    } else {
        None
    })
}

/// Сведения об архиве для `info`: имена (пусто, если заголовки зашифрованы), шифрование, скрытость имён.
pub struct ForeignInfo {
    pub entries: Vec<String>,
    pub encrypted: bool,
    pub hidden: bool,
}

pub fn inspect(path: &Path, f: Foreign) -> Result<ForeignInfo> {
    match f {
        Foreign::SevenZ => match ArchiveReader::open(path, Password::empty()) {
            Ok(r) => {
                let a = r.archive();
                let encrypted = (0..a.files.len()).any(|i| a.is_file_encrypted(i));
                let entries = a
                    .files
                    .iter()
                    .filter(|e| !e.is_anti_item())
                    .map(|e| e.name().to_string())
                    .collect();
                Ok(ForeignInfo {
                    entries,
                    encrypted,
                    hidden: false,
                })
            }
            // зашифрованы заголовки: имена не видны без пароля
            Err(sevenz_rust2::Error::PasswordRequired | sevenz_rust2::Error::MaybeBadPassword(_)) => Ok(ForeignInfo {
                entries: Vec::new(),
                encrypted: true,
                hidden: true,
            }),
            Err(e) => Err(anyhow!(e)),
        },
        #[cfg(not(feature = "rar"))]
        Foreign::Rar => bail!(rar_disabled()),
        #[cfg(feature = "rar")]
        Foreign::Rar => match unrar::Archive::new(path).open_for_listing() {
            Ok(list) => {
                let mut entries = Vec::new();
                let mut encrypted = list.has_encrypted_headers();
                for h in list {
                    let h = match h {
                        Ok(h) => h,
                        // имена зашифрованы: без пароля список недоступен
                        Err(e)
                            if matches!(
                                e.code,
                                unrar::error::Code::MissingPassword | unrar::error::Code::BadPassword
                            ) =>
                        {
                            return Ok(ForeignInfo {
                                entries: Vec::new(),
                                encrypted: true,
                                hidden: true,
                            });
                        }
                        Err(e) => return Err(rar_err(false)(e)),
                    };
                    encrypted |= h.is_encrypted();
                    entries.push(h.filename.to_string_lossy().into_owned());
                }
                Ok(ForeignInfo {
                    entries,
                    encrypted,
                    hidden: false,
                })
            }
            Err(e)
                if matches!(
                    e.code,
                    unrar::error::Code::MissingPassword | unrar::error::Code::BadPassword
                ) =>
            {
                Ok(ForeignInfo {
                    entries: Vec::new(),
                    encrypted: true,
                    hidden: true,
                })
            }
            Err(e) => Err(rar_err(false)(e)),
        },
        Foreign::Tar(codec) => {
            let items = scan_tar(path, codec, |_, _| Ok(()))?;
            Ok(ForeignInfo {
                entries: items
                    .iter()
                    .map(|i| {
                        let n = i.rel.to_string_lossy().replace('\\', "/");
                        if i.is_dir {
                            format!("{n}/")
                        } else {
                            n
                        }
                    })
                    .collect(),
                encrypted: false,
                hidden: false,
            })
        }
    }
}

// ---------- общие части распаковки ----------

struct Item {
    rel: PathBuf,
    is_dir: bool,
}

type Created = Vec<PathBuf>;

fn skipped(name: &str) {
    eprintln!(
        "{}",
        tr!(
            "⚠ link or special file skipped: {}",
            "⚠ ссылка или особый файл пропущены: {}",
            name
        )
    );
}

/// Проверка перед записью: каталог назначения, отсутствие конфликтов с существующими файлами.
fn prepare(dest: &Path, items: &[Item]) -> Result<PathBuf> {
    if items.is_empty() {
        bail!(tr!("the archive is empty", "архив пуст"));
    }
    fs::create_dir_all(dest)?;
    let root = dest.canonicalize()?;
    for it in items.iter().filter(|i| !i.is_dir) {
        let out = root.join(&it.rel);
        if fs::symlink_metadata(&out).is_ok() {
            bail!(tr!(
                "{} already exists: extraction cancelled",
                "{} уже существует — распаковка отменена",
                out.display()
            ));
        }
    }
    Ok(root)
}

fn new_file(root: &Path, rel: &Path, created: &mut Created) -> Result<File> {
    let out = root.join(rel);
    // сначала проверка ссылок, потом создание каталогов: create_dir_all иначе пошёл бы по ссылке за пределы папки
    ensure_no_symlinks(root, &out)?;
    if let Some(p) = out.parent() {
        fs::create_dir_all(p)?;
    }
    ensure_no_symlinks(root, &out)?;
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .with_context(|| tr!("could not create {}", "не удалось создать {}", out.display()))?;
    created.push(out);
    Ok(f)
}

fn new_dir(root: &Path, rel: &Path) -> Result<()> {
    let out = root.join(rel);
    ensure_no_symlinks(root, &out.join("_"))?;
    fs::create_dir_all(out)?;
    Ok(())
}

fn rollback(created: &Created) {
    for p in created.iter().rev() {
        let _ = fs::remove_file(p);
    }
}

fn register(items: &mut Vec<Item>, seen: &mut HashSet<String>, name: &str, is_dir: bool) -> Result<()> {
    let rel = match plain_rel(name) {
        Ok(r) => r,
        Err(_) if is_dir && name.trim_matches(['/', '\\', '.']).is_empty() => return Ok(()), // запись "./"
        Err(e) => return Err(e),
    };
    if !is_dir && !seen.insert(rel.to_string_lossy().to_lowercase()) {
        bail!(tr!(
            "entry {name:?} is duplicated in the archive",
            "запись {name:?} повторяется в архиве"
        ));
    }
    items.push(Item { rel, is_dir });
    Ok(())
}

fn need_password(has: bool) -> Result<()> {
    if !has {
        bail!(tr!(
            "the archive is password-protected: enter the password",
            "архив защищён паролем — введите пароль"
        ));
    }
    Ok(())
}

/// Распаковывает 7z / RAR / tar.*. `password` нужен только зашифрованным архивам.
pub fn unpack_foreign(path: &Path, f: Foreign, dest: &Path, password: Option<&str>) -> Result<()> {
    let info = inspect(path, f)?;
    if info.encrypted {
        need_password(password.is_some())?;
    }
    match f {
        Foreign::Tar(codec) => unpack_tar(path, codec, dest),
        Foreign::SevenZ => unpack_7z(path, dest, password),
        #[cfg(feature = "rar")]
        Foreign::Rar => unpack_rar(path, dest, password),
        #[cfg(not(feature = "rar"))]
        Foreign::Rar => bail!(rar_disabled()),
    }
}

// ---------- tar ----------

fn open_tar(path: &Path, codec: TarCodec) -> Result<Box<dyn Read>> {
    let f = BufReader::new(File::open(path)?);
    Ok(match codec {
        TarCodec::Plain => Box::new(f),
        TarCodec::Gz => Box::new(flate2::read::MultiGzDecoder::new(f)),
        TarCodec::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(f)),
        TarCodec::Xz => Box::new(lzma_rust2::XzReader::new(f, true)),
        TarCodec::Zst => Box::new(zstd::stream::read::Decoder::new(f)?),
    })
}

fn not_tar(e: impl std::fmt::Display) -> anyhow::Error {
    anyhow!(tr!(
        "this is not a valid tar archive or it is damaged ({e})",
        "это не tar-архив или он повреждён ({e})"
    ))
}

/// Проходит по tar: проверяет имена, пропускает ссылки, для каждой записи вызывает `sink`.
/// В конце дочитывает поток до конца — так проверяется контрольная сумма gz/xz/zstd.
fn scan_tar(
    path: &Path,
    codec: TarCodec,
    mut sink: impl FnMut(&Item, Option<&mut dyn Read>) -> Result<()>,
) -> Result<Vec<Item>> {
    let mut ar = tar::Archive::new(open_tar(path, codec)?);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    {
        let entries = ar.entries().map_err(not_tar)?;
        for e in entries {
            let mut e = e.map_err(not_tar)?;
            let name = e.path().map_err(not_tar)?.to_string_lossy().into_owned();
            let kind = e.header().entry_type();
            let is_dir = kind.is_dir();
            if !(is_dir || kind.is_file()) {
                skipped(&name);
                continue;
            }
            let before = items.len();
            register(&mut items, &mut seen, &name, is_dir)?;
            if items.len() == before {
                continue;
            }
            let it = items.last().expect("just pushed");
            if is_dir {
                sink(it, None)?;
            } else {
                sink(it, Some(&mut e))?;
            }
        }
    }
    io::copy(&mut ar.into_inner(), &mut io::sink()).map_err(not_tar)?;
    Ok(items)
}

fn unpack_tar(path: &Path, codec: TarCodec, dest: &Path) -> Result<()> {
    // 1. Полная проверка до записи на диск: всё или ничего.
    let items = scan_tar(path, codec, |_, r| {
        if let Some(r) = r {
            io::copy(r, &mut io::sink())?;
        }
        Ok(())
    })?;
    // 2. Запись.
    let root = prepare(dest, &items)?;
    let mut created = Created::new();
    let res = scan_tar(path, codec, |it, r| match r {
        None => new_dir(&root, &it.rel),
        Some(r) => {
            let mut w = new_file(&root, &it.rel, &mut created)?;
            io::copy(r, &mut w)?;
            Ok(())
        }
    });
    if let Err(e) = res {
        rollback(&created);
        return Err(e);
    }
    Ok(())
}

// ---------- 7z ----------

fn err7(e: sevenz_rust2::Error) -> anyhow::Error {
    match e {
        sevenz_rust2::Error::PasswordRequired => anyhow!(tr!(
            "the archive is password-protected: enter the password",
            "архив защищён паролем — введите пароль"
        )),
        sevenz_rust2::Error::MaybeBadPassword(_) => anyhow!(tr!(
            "wrong password or damaged archive",
            "неверный пароль или повреждённый архив"
        )),
        other => anyhow!(other),
    }
}

fn is_7z_link(e: &ArchiveEntry) -> bool {
    let a = e.windows_attributes();
    let unix_symlink = a & 0x8000 != 0 && (a >> 16) & 0o170000 == 0o120000;
    unix_symlink || a & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
}

/// Проход по 7z; `sink` получает данные файла (None — каталог).
fn scan_7z(
    path: &Path,
    password: Option<&str>,
    mut sink: impl FnMut(&Item, Option<&mut dyn Read>) -> Result<()>,
) -> Result<Vec<Item>> {
    let pw = password.map_or_else(Password::empty, Password::new);
    let mut rd = ArchiveReader::open(path, pw).map_err(err7)?;
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut failure: Option<anyhow::Error> = None;
    let res = rd.for_each_entries(|entry, reader| {
        let step = (|| -> Result<()> {
            if entry.is_anti_item() {
                return Ok(());
            }
            if is_7z_link(entry) {
                skipped(entry.name());
                return Ok(());
            }
            let is_dir = entry.is_directory();
            let before = items.len();
            register(&mut items, &mut seen, entry.name(), is_dir)?;
            if items.len() == before {
                return Ok(());
            }
            let it = items.last().expect("just pushed");
            if is_dir {
                sink(it, None)
            } else {
                sink(it, Some(reader))
            }
        })();
        match step {
            Ok(()) => Ok(true),
            Err(e) => {
                failure = Some(e);
                Err(sevenz_rust2::Error::Io(io::Error::other("aborted"), "aborted".into()))
            }
        }
    });
    if let Some(e) = failure {
        return Err(e);
    }
    res.map_err(err7)?;
    Ok(items)
}

fn unpack_7z(path: &Path, dest: &Path, password: Option<&str>) -> Result<()> {
    let items = scan_7z(path, password, |_, r| {
        if let Some(r) = r {
            io::copy(r, &mut io::sink())?;
        }
        Ok(())
    })?;
    let root = prepare(dest, &items)?;
    let mut created = Created::new();
    let res = scan_7z(path, password, |it, r| match r {
        None => new_dir(&root, &it.rel),
        Some(r) => {
            let mut w = new_file(&root, &it.rel, &mut created)?;
            io::copy(r, &mut w)?;
            Ok(())
        }
    });
    if let Err(e) = res {
        rollback(&created);
        return Err(e);
    }
    Ok(())
}

// ---------- RAR ----------
// Чтение RAR — необязательная функция (`--features rar`, включена по умолчанию): она тянет C++-библиотеку unrar.

#[cfg(not(feature = "rar"))]
fn rar_disabled() -> String {
    tr!(
        "RAR support is not included in this build (use the full build)",
        "поддержка RAR не включена в эту сборку (используйте полную сборку)"
    )
}

#[cfg(feature = "rar")]
fn rar_err(has_pw: bool) -> impl Fn(unrar::error::UnrarError) -> anyhow::Error {
    move |e| match e.code {
        unrar::error::Code::MissingPassword => anyhow!(tr!(
            "the archive is password-protected: enter the password",
            "архив защищён паролем — введите пароль"
        )),
        unrar::error::Code::BadPassword => anyhow!(tr!("wrong password", "неверный пароль")),
        _ if has_pw => anyhow!(tr!(
            "{e} (a wrong password is also possible)",
            "{e} (возможно, неверный пароль)"
        )),
        _ => anyhow!(e),
    }
}

#[cfg(feature = "rar")]
/// Классификация записи RAR: `Some(is_dir)` — обработать, `None` — пропустить.
fn rar_kind(e: &unrar::FileHeader) -> Result<Option<bool>> {
    if e.is_split() {
        bail!(tr!(
            "multi-volume RAR archives are not supported",
            "многотомные RAR-архивы не поддерживаются"
        ));
    }
    let a = e.file_attr;
    let link = (a & 0o170000 == 0o120000) || (a & 0x400 != 0 && !e.is_directory());
    if link {
        skipped(&e.filename.to_string_lossy());
        return Ok(None);
    }
    Ok(if e.is_directory() {
        Some(true)
    } else if e.is_file() {
        Some(false)
    } else {
        None
    })
}

#[cfg(feature = "rar")]
fn open_rar(
    path: &Path,
    password: Option<&str>,
) -> Result<unrar::OpenArchive<unrar::Process, unrar::CursorBeforeHeader>> {
    let a = match password {
        Some(p) => unrar::Archive::with_password(path, p),
        None => unrar::Archive::new(path),
    };
    a.open_for_processing().map_err(rar_err(password.is_some()))
}

#[cfg(feature = "rar")]
fn unpack_rar(path: &Path, dest: &Path, password: Option<&str>) -> Result<()> {
    let err = rar_err(password.is_some());
    // 1. Проверка (контрольные суммы каждого файла) до записи на диск.
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut ar = open_rar(path, password)?;
    while let Some(h) = ar.read_header().map_err(&err)? {
        let name = h.entry().filename.to_string_lossy().into_owned();
        ar = match rar_kind(h.entry())? {
            Some(true) => {
                register(&mut items, &mut seen, &name, true)?;
                h.skip().map_err(&err)?
            }
            Some(false) => {
                register(&mut items, &mut seen, &name, false)?;
                h.test().map_err(&err)?
            }
            None => h.skip().map_err(&err)?,
        };
    }
    // 2. Запись.
    let root = prepare(dest, &items)?;
    let mut created = Created::new();
    let res = (|| -> Result<()> {
        let mut ar = open_rar(path, password)?;
        let mut k = 0;
        while let Some(h) = ar.read_header().map_err(&err)? {
            let name = h.entry().filename.to_string_lossy().into_owned();
            ar = match rar_kind(h.entry())? {
                Some(is_dir) => {
                    // запись "./" не попала в список — пропускаем так же
                    if plain_rel(&name).is_err() {
                        h.skip().map_err(&err)?
                    } else {
                        let it = &items[k];
                        k += 1;
                        if is_dir {
                            new_dir(&root, &it.rel)?;
                            h.skip().map_err(&err)?
                        } else {
                            let out = root.join(&it.rel);
                            if let Some(p) = out.parent() {
                                fs::create_dir_all(p)?;
                            }
                            ensure_no_symlinks(&root, &out)?;
                            let next = h.extract_to(&out).map_err(&err)?;
                            created.push(out);
                            next
                        }
                    }
                }
                None => h.skip().map_err(&err)?,
            };
        }
        Ok(())
    })();
    if let Err(e) = res {
        rollback(&created);
        return Err(e);
    }
    Ok(())
}

// ---------- SHA-256 архива ----------

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| tr!("could not read {}", "не прочитан {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// `архив.zlock` → `архив.zlock.sha256`
pub fn sidecar_path(archive: &Path) -> PathBuf {
    let mut s = archive.as_os_str().to_owned();
    s.push(".sha256");
    PathBuf::from(s)
}

/// Пишет рядом с архивом файл `.sha256` в формате `sha256sum` (`хеш␣␣имя`). Возвращает путь и хеш.
pub fn write_sidecar(archive: &Path) -> Result<(PathBuf, String)> {
    let hash = sha256_file(archive)?;
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let p = sidecar_path(archive);
    // не пишем «сквозь» ссылку и не затираем что-либо, кроме обычного файла
    if let Ok(m) = fs::symlink_metadata(&p) {
        if !m.file_type().is_file() {
            bail!(tr!(
                "{} exists and is not a regular file",
                "{} существует и не является обычным файлом",
                p.display()
            ));
        }
    }
    fs::write(&p, format!("{hash}  {name}\n"))
        .with_context(|| tr!("could not create {}", "не удалось создать {}", p.display()))?;
    Ok((p, hash))
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Достаёт ожидаемый хеш: из строки (`sha256:…`, пробелы допустимы) или из файла `.sha256`/`SHA256SUMS`.
fn expected_hash(archive: &Path, expected: &str) -> Result<String> {
    let e = expected.trim().trim_matches('"');
    let direct = e
        .strip_prefix("sha256:")
        .or_else(|| e.strip_prefix("SHA256:"))
        .unwrap_or(e)
        .trim();
    if is_hash(direct) {
        return Ok(direct.to_lowercase());
    }
    let text = fs::read_to_string(e).with_context(|| {
        tr!(
            "expected a SHA-256 hash (64 hex characters) or a .sha256 file: {e}",
            "ожидается хеш SHA-256 (64 hex-символа) или файл .sha256: {e}"
        )
    })?;
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut lines = Vec::new();
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut parts = l.splitn(2, char::is_whitespace);
        let h = parts.next().unwrap_or("");
        let n = parts.next().unwrap_or("").trim().trim_start_matches('*');
        if is_hash(h) {
            lines.push((h.to_lowercase(), n.to_string()));
        }
    }
    match lines.len() {
        0 => bail!(tr!("no SHA-256 hash found in {e}", "в {e} не найден хеш SHA-256")),
        1 => Ok(lines.remove(0).0),
        _ => lines
            .into_iter()
            .find(|(_, n)| *n == name)
            .map(|(h, _)| h)
            .with_context(|| tr!("{e} has no line for {name}", "в {e} нет строки для {name}")),
    }
}

/// Сверяет SHA-256 архива с ожидаемым. `expected`: хеш, путь к `.sha256`-файлу
/// или пусто — тогда берётся `<архив>.sha256` рядом. Возвращает хеш при совпадении.
pub fn verify_sha256(archive: &Path, expected: Option<&str>) -> Result<String> {
    let want = match expected.map(str::trim).filter(|s| !s.is_empty()) {
        Some(e) => expected_hash(archive, e)?,
        None => {
            let side = sidecar_path(archive);
            if !side.is_file() {
                bail!(tr!(
                    "no SHA-256 to check against: paste the hash, choose a .sha256 file or put {} next to the archive",
                    "нечем сверять SHA-256: вставьте хеш, выберите файл .sha256 или положите {} рядом с архивом",
                    side.display()
                ));
            }
            expected_hash(archive, &side.to_string_lossy())?
        }
    };
    let got = sha256_file(archive)?;
    if got != want {
        bail!(tr!(
            "SHA-256 does not match: the archive was modified or damaged, extraction cancelled\n  expected: {want}\n  actual:   {got}",
            "SHA-256 не совпадает: архив изменён или повреждён, распаковка отменена\n  ожидалось: {want}\n  получено:  {got}"
        ));
    }
    Ok(got)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{describe, detect, unpack_with_credentials, Credentials, Kind, PackOpts};
    use crate::kdf::Factors;
    use crate::osrng::OsRng;
    use rand::Rng;
    use zeroize::Zeroizing;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zlock-fmt-{tag}-{}", OsRng.next_u64()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn data(d: &Path) -> PathBuf {
        fs::create_dir_all(d.join("data/sub")).unwrap();
        fs::write(d.join("data/a.txt"), "hello").unwrap();
        fs::write(d.join("data/sub/b.txt"), "world".repeat(1000)).unwrap();
        d.join("data")
    }

    fn opts(input: PathBuf, out: PathBuf, format: Format, pw: Option<&str>) -> PackOpts {
        PackOpts {
            inputs: vec![input],
            output: out,
            factors: Factors {
                hw: false,
                phrase: false,
                password: pw.is_some(),
                pq: false,
            },
            phrase: None,
            password: pw.map(|p| Zeroizing::new(p.to_string())),
            recipient: None,
            for_hwid: None,
            allow_weak: false,
            force: false,
            format,
            sha256: false,
        }
    }

    fn cred(pw: Option<&str>) -> Credentials {
        Credentials {
            password: pw.map(|p| Zeroizing::new(p.to_string())),
            ..Default::default()
        }
    }

    #[test]
    fn output_paths_follow_the_format() {
        let f = |fmt, s: &str| output_path(fmt, Path::new(s)).to_string_lossy().replace('\\', "/");
        assert_eq!(f(Format::Zip, "a"), "a.zip");
        assert_eq!(f(Format::Zip, "a.zlock"), "a.zip");
        assert_eq!(f(Format::SevenZ, "a.ZIP"), "a.7z");
        assert_eq!(f(Format::SevenZ, "a.7z"), "a.7z");
        assert_eq!(f(Format::TarGz, "x/a.tgz"), "x/a.tar.gz");
        assert_eq!(f(Format::TarGz, "a.tar.gz"), "a.tar.gz");
        assert_eq!(f(Format::TarGz, "report.pdf"), "report.pdf.tar.gz");
        assert!(Format::parse("7Z").unwrap() == Format::SevenZ && Format::parse("").unwrap() == Format::Zlock);
        assert!(Format::parse("rar").is_err());
    }

    #[test]
    fn zip_with_password_roundtrip() {
        let d = tmp("zip");
        let out = pack_it(&d, Format::Zip, Some("password-1"));
        assert!(out.ends_with("x.zip"));
        assert!(matches!(detect(&out).unwrap(), Kind::Plain { encrypted: true }));
        assert!(unpack_with_credentials(&out, &d.join("o1"), cred(Some("wrong-pass1"))).is_err());
        assert!(!d.join("o1").exists());
        unpack_with_credentials(&out, &d.join("o2"), cred(Some("password-1"))).unwrap();
        assert_eq!(fs::read_to_string(d.join("o2/data/a.txt")).unwrap(), "hello");
    }

    fn pack_it(d: &Path, format: Format, pw: Option<&str>) -> PathBuf {
        let input = data(d);
        crate::archive::pack(opts(input, d.join("x"), format, pw)).unwrap()
    }

    #[test]
    fn sevenz_with_password_hides_names_and_roundtrips() {
        let d = tmp("7z");
        let out = pack_it(&d, Format::SevenZ, Some("password-1"));
        assert!(out.ends_with("x.7z"));
        let i = describe(&out).unwrap();
        assert!(
            i.generic && i.hidden && i.entries.is_empty() && i.factors == "password",
            "{}",
            i.format
        );
        let raw = fs::read(&out).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"a.txt") && !raw.windows(5).any(|w| w == b"hello"));
        assert!(unpack_with_credentials(&out, &d.join("o0"), cred(None)).is_err());
        assert!(unpack_with_credentials(&out, &d.join("o1"), cred(Some("wrong-pass1"))).is_err());
        assert!(!d.join("o0").exists() && !d.join("o1").exists());
        unpack_with_credentials(&out, &d.join("o2"), cred(Some("password-1"))).unwrap();
        assert_eq!(fs::read_to_string(d.join("o2/data/a.txt")).unwrap(), "hello");
        assert_eq!(fs::read_to_string(d.join("o2/data/sub/b.txt")).unwrap().len(), 5000);
    }

    #[test]
    fn tar_gz_roundtrip_and_no_encryption() {
        let d = tmp("tgz");
        let out = pack_it(&d, Format::TarGz, None);
        assert!(out.ends_with("x.tar.gz"));
        let i = describe(&out).unwrap();
        assert!(i.generic && !i.hidden && i.factors.is_empty());
        assert!(i.entries.iter().any(|n| n == "data/sub/b.txt"), "{:?}", i.entries);
        unpack_with_credentials(&out, &d.join("o"), cred(None)).unwrap();
        assert_eq!(fs::read_to_string(d.join("o/data/a.txt")).unwrap(), "hello");
        // шифрование tar.gz запрошено — отказ вместо молчаливой «защиты»
        let r = crate::archive::pack(opts(d.join("data"), d.join("y"), Format::TarGz, Some("password-1")));
        assert!(r.is_err());
        // фраза/железо вне zlock — отказ
        let mut o = opts(d.join("data"), d.join("z"), Format::Zip, Some("password-1"));
        o.factors.phrase = true;
        assert!(crate::archive::pack(o).is_err());
        // короткий пароль
        assert!(crate::archive::pack(opts(d.join("data"), d.join("w"), Format::SevenZ, Some("short"))).is_err());
    }

    #[test]
    fn tar_corruption_is_detected_before_writing() {
        let d = tmp("tgzbad");
        let out = pack_it(&d, Format::TarGz, None);
        let mut b = fs::read(&out).unwrap();
        let n = b.len() / 2;
        b[n] ^= 0xff;
        fs::write(&out, b).unwrap();
        assert!(unpack_with_credentials(&out, &d.join("o"), cred(None)).is_err());
        assert!(!d.join("o").exists());
    }

    fn raw_tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, kind, body) in entries {
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes()); // в обход проверок set_path
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::new(*kind));
            if *kind == b'2' {
                h.set_link_name("/etc/passwd").unwrap();
            }
            h.set_cksum();
            b.append(&h, &body[..]).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn tar_unsafe_entries_write_nothing() {
        for bad in ["../evil.txt", "a/../../evil.txt", "/etc/evil", "C:/evil.txt"] {
            let d = tmp("tarbad");
            let t = d.join("a.tar");
            fs::write(&t, raw_tar(&[("ok.txt", b'0', b"1"), (bad, b'0', b"x")])).unwrap();
            let out = d.join("out");
            assert!(unpack_with_credentials(&t, &out, cred(None)).is_err(), "{bad}");
            assert!(!out.exists() && !d.join("evil.txt").exists(), "{bad}");
        }
    }

    #[test]
    fn tar_links_are_skipped_and_duplicates_rejected() {
        let d = tmp("tarlnk");
        let t = d.join("a.tar");
        fs::write(&t, raw_tar(&[("link", b'2', b""), ("real.txt", b'0', b"data")])).unwrap();
        unpack_with_credentials(&t, &d.join("out"), cred(None)).unwrap();
        assert!(!d.join("out/link").exists());
        assert_eq!(fs::read_to_string(d.join("out/real.txt")).unwrap(), "data");
        let t2 = d.join("b.tar");
        fs::write(&t2, raw_tar(&[("A.txt", b'0', b"1"), ("a.txt", b'0', b"2")])).unwrap();
        assert!(unpack_with_credentials(&t2, &d.join("out2"), cred(None)).is_err());
        assert!(!d.join("out2").exists());
    }

    #[test]
    fn tar_never_overwrites_and_rolls_back() {
        let d = tmp("tarover");
        let t = d.join("a.tar");
        fs::write(&t, raw_tar(&[("a.txt", b'0', b"new"), ("b.txt", b'0', b"new")])).unwrap();
        fs::create_dir_all(d.join("out")).unwrap();
        fs::write(d.join("out/b.txt"), "old").unwrap();
        assert!(unpack_with_credentials(&t, &d.join("out"), cred(None)).is_err());
        assert_eq!(fs::read_to_string(d.join("out/b.txt")).unwrap(), "old");
        assert!(!d.join("out/a.txt").exists());
    }

    #[test]
    fn tar_other_codecs() {
        let d = tmp("codecs");
        let t = raw_tar(&[("dir/f.txt", b'0', b"payload")]);
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut z = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        z.write_all(&t).unwrap();
        cases.push(("gz", z.finish().unwrap()));
        let mut b = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        b.write_all(&t).unwrap();
        cases.push(("bz2", b.finish().unwrap()));
        cases.push(("zst", zstd::stream::encode_all(&t[..], 3).unwrap()));
        cases.push(("tar", t.clone()));
        for (ext, bytes) in cases {
            let p = d.join(format!("a.{ext}"));
            fs::write(&p, bytes).unwrap();
            assert!(matches!(detect(&p).unwrap(), Kind::Foreign { .. }), "{ext}");
            unpack_with_credentials(&p, &d.join(format!("out-{ext}")), cred(None)).unwrap();
            assert_eq!(
                fs::read_to_string(d.join(format!("out-{ext}/dir/f.txt"))).unwrap(),
                "payload",
                "{ext}"
            );
        }
        // gzip, внутри которого не tar
        let mut z = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        z.write_all(&vec![b'x'; 3000]).unwrap();
        fs::write(d.join("plain.gz"), z.finish().unwrap()).unwrap();
        assert!(unpack_with_credentials(&d.join("plain.gz"), &d.join("outp"), cred(None)).is_err());
        assert!(!d.join("outp").exists());
    }

    // ---------- RAR: готовые архивы из пакета unrar (tests/data) ----------

    #[cfg(feature = "rar")]
    fn rar(name: &str, d: &Path) -> PathBuf {
        let p = d.join(name);
        fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name), &p).unwrap();
        p
    }

    #[cfg(feature = "rar")]
    #[test]
    fn rar_plain_encrypted_and_hidden_headers() {
        let d = tmp("rar");
        let plain = rar("version.rar", &d);
        let i = describe(&plain).unwrap();
        assert!(
            i.generic && i.factors.is_empty() && i.entries == vec!["VERSION"],
            "{:?}",
            i.entries
        );
        unpack_with_credentials(&plain, &d.join("o1"), cred(None)).unwrap();
        assert!(d.join("o1/VERSION").is_file());

        let enc = rar("crypted.rar", &d);
        assert_eq!(describe(&enc).unwrap().factors, "password");
        assert!(unpack_with_credentials(&enc, &d.join("o2"), cred(None)).is_err());
        assert!(unpack_with_credentials(&enc, &d.join("o2"), cred(Some("nope"))).is_err());
        assert!(!d.join("o2").exists());
        unpack_with_credentials(&enc, &d.join("o3"), cred(Some("unrar"))).unwrap();

        let hdr = rar("comment-hpw-password.rar", &d);
        let i = describe(&hdr).unwrap();
        assert!(i.hidden && i.entries.is_empty() && i.factors == "password");
        unpack_with_credentials(&hdr, &d.join("o4"), cred(Some("password"))).unwrap();
        assert!(fs::read_dir(d.join("o4")).unwrap().count() > 0);
    }

    #[cfg(feature = "rar")]
    #[test]
    fn garbage_rar_is_an_error_not_a_crash() {
        let d = tmp("rargarbage");
        let p = d.join("x.rar");
        fs::write(&p, b"Rar!\x1a\x07\x00 this is not really an archive").unwrap();
        assert!(unpack_with_credentials(&p, &d.join("o"), cred(None)).is_err());
        assert!(!d.join("o").exists());
    }

    // ---------- SHA-256 ----------

    #[test]
    fn sha256_sidecar_hash_and_file_checks() {
        let d = tmp("sha");
        let mut o = opts(data(&d), d.join("x"), Format::Zip, Some("password-1"));
        o.sha256 = true;
        let out = crate::archive::pack(o).unwrap();
        let side = sidecar_path(&out);
        assert!(side.is_file());
        let hash = sha256_file(&out).unwrap();
        assert!(fs::read_to_string(&side)
            .unwrap()
            .starts_with(&format!("{hash}  x.zip")));
        // соседний файл, явный хеш (в любом регистре и с префиксом), файл по пути
        assert_eq!(verify_sha256(&out, None).unwrap(), hash);
        assert!(verify_sha256(&out, Some(&hash.to_uppercase())).is_ok());
        assert!(verify_sha256(&out, Some(&format!("sha256:{hash}"))).is_ok());
        assert!(verify_sha256(&out, Some(side.to_str().unwrap())).is_ok());
        // файл с несколькими строками — берётся строка с именем архива
        let sums = d.join("SHA256SUMS");
        fs::write(&sums, format!("{}  other.zip\n{hash} *x.zip\n", "0".repeat(64))).unwrap();
        assert!(verify_sha256(&out, Some(sums.to_str().unwrap())).is_ok());
        // мусор вместо хеша и отсутствие файла
        assert!(verify_sha256(&out, Some("not-a-hash")).is_err());
        fs::remove_file(&side).unwrap();
        assert!(verify_sha256(&out, None).is_err());
        // подмена: отказ до распаковки, ничего не записано, пароль не нужен для отказа
        let mut b = fs::read(&out).unwrap();
        let n = b.len() / 2;
        b[n] ^= 1;
        fs::write(&out, b).unwrap();
        let mut c = cred(Some("password-1"));
        c.sha256 = Some(hash.clone());
        let e = unpack_with_credentials(&out, &d.join("o"), c).unwrap_err().to_string();
        assert!(e.contains("SHA-256") && !d.join("o").exists(), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn sidecar_refuses_symlink_target() {
        let d = std::env::temp_dir().join(format!("zl-sc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        let arc = d.join("a.7z");
        fs::write(&arc, "data").unwrap();
        std::os::unix::fs::symlink(&victim, sidecar_path(&arc)).unwrap();
        assert!(write_sidecar(&arc).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn sha256_is_off_unless_requested() {
        let d = tmp("shaoff");
        let out = pack_it(&d, Format::Zip, Some("password-1"));
        assert!(!sidecar_path(&out).exists());
    }
}
