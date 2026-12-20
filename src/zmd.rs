// zlock — формат документов .zmd (Markdown + ресурсы в одном файле)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// `.zmd` — реализация идеи MDZip (https://github.com/mdzip-project/mdzip-spec, версия 1.x):
//   * обычный `.zmd` — это ZIP (Stored/Deflate) с `manifest.json`, точкой входа (`index.md`)
//     и ресурсами (`images/…`). Такой файл читается любым MDZip-совместимым средством
//     (достаточно переименовать в `.mdz`) и обычным архиватором;
//   * защищённый `.zmd` — тот же набор файлов внутри контейнера ZLOCK (пароль, фраза, железо,
//     постквантовый ключ; имена и размеры скрыты). Это расширение zlock: спецификация MDZip
//     шифрование запрещает, поэтому защищённый файл другим программам не откроется.
//
// Правила путей, разрешения точки входа и ссылок — по спецификации MDZip. Нарушающие правила
// записи отвергаются, а не «чинятся» молча.
use crate::archive::{self, Credentials, Kind, PackOpts};
use crate::formats::Format;
use crate::kdf::Factors;
use crate::osrng::OsRng;
use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use pulldown_cmark::{html, CowStr, Event, Options, Parser, Tag};
use rand::Rng;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;
use walkdir::WalkDir;
use zeroize::Zeroizing;
use zip::write::FileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Расширение файлов документов.
pub const EXT: &str = "zmd";
/// Версия спецификации MDZip, по которой пишутся манифесты.
pub const SPEC_VERSION: &str = "1.2.2";
pub const MANIFEST: &str = "manifest.json";
pub const DEFAULT_ENTRY: &str = "index.md";

/// Пределы против «бомб» и мусора (спецификация требует лимиты у потребителя).
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_TOTAL: u64 = 512 * 1024 * 1024;
pub const MAX_RATIO: u64 = 1000;
const MAX_PATH: usize = 1024;

/// Документ в памяти: манифест + файлы (без `manifest.json`), ключи — пути в NFC.
#[derive(Clone, Debug, Default)]
pub struct Document {
    pub manifest: Map<String, Value>,
    pub files: BTreeMap<String, Vec<u8>>,
}

// ---------- пути ----------

/// Проверяет путь внутри архива по правилам MDZip и возвращает его в NFC.
pub fn validate_path(name: &str) -> Result<String> {
    let bad = |why: &str| anyhow!(tr!("invalid path {name:?}: {why}", "недопустимый путь {name:?}: {why}"));
    if name.is_empty() || name.len() > MAX_PATH {
        return Err(bad(&tr!("empty or too long", "пустой или слишком длинный")));
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(bad(&tr!(
            "must be relative to the root",
            "путь должен быть относительным"
        )));
    }
    if let Some(c) = name
        .chars()
        .find(|c| c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(bad(&tr!("forbidden character {c:?}", "запрещённый символ {c:?}")));
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(bad(&tr!("empty, '.' or '..' segment", "пустой сегмент, «.» или «..»")));
        }
    }
    Ok(name.nfc().collect())
}

fn is_markdown(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.ends_with(".md") || l.ends_with(".markdown")
}

fn is_support_file(name: &str) -> bool {
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "README" | "AGENTS" | "LICENSE" | "CHANGELOG" | "CONTRIBUTING"
    )
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Кодирует путь внутри документа для ссылки Markdown (по сегментам).
pub fn percent_encode_path(p: &str) -> String {
    p.split('/').map(percent_encode_segment).collect::<Vec<_>>().join("/")
}

fn percent_encode_segment(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn has_scheme(s: &str) -> bool {
    let mut it = s.chars();
    it.next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.split_once(':').is_some_and(|(sch, _)| {
            sch.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        })
}

/// Ссылка из Markdown → путь внутри архива. `None` — внешняя, якорь или недопустимая ссылка.
/// `..` выше корня не «обрезается» (ссылка считается неразрешённой).
pub fn resolve_link(base_entry: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') || href.starts_with('/') || href.contains('\\') || has_scheme(href) {
        return None;
    }
    let path = href.split(['?', '#']).next()?;
    let mut parts: Vec<String> = base_entry.split('/').map(str::to_owned).collect();
    parts.pop(); // имя самого документа
    for seg in path.split('/') {
        let seg = percent_decode(seg)?;
        if seg.contains(['/', '\\', '\0']) {
            return None;
        }
        match seg.as_str() {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s.to_owned()),
        }
    }
    validate_path(&parts.join("/")).ok()
}

// ---------- манифест ----------

fn semver_ok(v: &str) -> Option<u64> {
    let core = v.split(['-', '+']).next()?;
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3
        || nums
            .iter()
            .any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    nums[0].parse().ok()
}

fn check_manifest(m: &Map<String, Value>) -> Result<()> {
    let wrong = |f: &str| {
        anyhow!(tr!(
            "manifest.json: invalid field {f}",
            "manifest.json: неверное поле {f}"
        ))
    };
    if let Some(spec) = m.get("spec") {
        let o = spec.as_object().ok_or_else(|| wrong("spec"))?;
        if let Some(v) = o.get("version") {
            let major =
                semver_ok(v.as_str().ok_or_else(|| wrong("spec.version"))?).ok_or_else(|| wrong("spec.version"))?;
            if major > 1 {
                bail!(tr!(
                    "the document uses a newer MDZip spec (major {major}); update ZLock",
                    "документ использует более новую версию спецификации MDZip (major {major}); обновите ZLock"
                ));
            }
        }
    }
    if let Some(mode) = m.get("mode") {
        if !matches!(mode.as_str(), Some("document" | "project")) {
            return Err(wrong("mode"));
        }
    }
    if let Some(e) = m.get("entryPoint") {
        if !e.is_string() {
            return Err(wrong("entryPoint"));
        }
    }
    Ok(())
}

/// Текущее время UTC в RFC 3339 (без внешних зависимостей).
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // гражданская дата по алгоритму Говарда Хиннанта
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Заголовок по первой строке `# …`.
pub fn title_from_markdown(md: &str) -> Option<String> {
    md.lines()
        .find_map(|l| l.strip_prefix("# "))
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

impl Document {
    /// Новый документ с заголовком и точкой входа `index.md`.
    pub fn new(title: &str) -> Self {
        let mut d = Self::default();
        d.files
            .insert(DEFAULT_ENTRY.into(), format!("# {title}\n\n").into_bytes());
        d.manifest.insert("title".into(), json!(title));
        d
    }

    /// Точка входа по правилам спецификации (без молчаливых подмен).
    pub fn entry(&self) -> Result<String> {
        if let Some(v) = self.manifest.get("entryPoint") {
            let raw = v.as_str().unwrap_or_default();
            let name = validate_path(raw).map_err(|_| {
                anyhow!(tr!(
                    "the manifest entryPoint is invalid: {raw:?}",
                    "entryPoint в манифесте недопустим: {raw:?}"
                ))
            })?;
            if !self.files.contains_key(&name) {
                bail!(tr!(
                    "the entry point {name:?} named in the manifest is missing",
                    "точка входа {name:?} из манифеста отсутствует в документе"
                ));
            }
            return Ok(name);
        }
        if self.files.contains_key(DEFAULT_ENTRY) {
            return Ok(DEFAULT_ENTRY.into());
        }
        let roots: Vec<&String> = self
            .files
            .keys()
            .filter(|n| !n.contains('/') && is_markdown(n))
            .collect();
        let main: Vec<&&String> = roots.iter().filter(|n| !is_support_file(n)).collect();
        match (main.len(), roots.len()) {
            (1, _) => Ok((*main[0]).clone()),
            (0, 1) => Ok(roots[0].clone()),
            _ => bail!(tr!(
                "cannot choose the entry point: add index.md or set entryPoint in manifest.json",
                "не удалось выбрать точку входа: добавьте index.md или укажите entryPoint в manifest.json"
            )),
        }
    }

    pub fn markdown(&self) -> Result<String> {
        let e = self.entry()?;
        String::from_utf8(self.files[&e].clone()).map_err(|_| anyhow!(tr!("{e} is not valid UTF-8", "{e} не в UTF-8")))
    }

    pub fn set_markdown(&mut self, md: &str) -> Result<()> {
        let e = self.entry().unwrap_or_else(|_| DEFAULT_ENTRY.into());
        self.files.insert(e, md.replace("\r\n", "\n").into_bytes());
        Ok(())
    }

    pub fn title(&self) -> String {
        self.manifest
            .get("title")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| self.markdown().ok().and_then(|m| title_from_markdown(&m)))
            .unwrap_or_default()
    }

    /// Добавляет (или заменяет) ресурс; возвращает его путь в документе.
    pub fn add_asset(&mut self, path: &str, bytes: Vec<u8>) -> Result<String> {
        let p = validate_path(path)?;
        if p == MANIFEST {
            bail!(tr!("manifest.json is reserved", "имя manifest.json зарезервировано"));
        }
        if self
            .files
            .keys()
            .any(|k| k.starts_with(&format!("{p}/")) || p.starts_with(&format!("{k}/")))
        {
            bail!(tr!(
                "{p} conflicts with a folder or file",
                "{p} конфликтует с папкой или файлом"
            ));
        }
        self.files.insert(p.clone(), bytes);
        Ok(p)
    }

    /// Приводит манифест к виду, который обязан писать производитель (сохраняя неизвестные поля).
    pub fn finalize_manifest(&mut self) -> Result<()> {
        let entry = self.entry()?;
        let md = self.markdown().unwrap_or_default();
        let m = &mut self.manifest;
        let spec = m.entry("spec").or_insert_with(|| json!({}));
        if let Some(o) = spec.as_object_mut() {
            o.entry("name").or_insert(json!("mdzip"));
            o.entry("version").or_insert(json!(SPEC_VERSION));
        }
        m.insert("entryPoint".into(), json!(entry));
        m.entry("mode").or_insert(json!("document"));
        if !m
            .get("title")
            .is_some_and(|t| t.as_str().is_some_and(|t| !t.is_empty()))
        {
            if let Some(t) = title_from_markdown(&md) {
                m.insert("title".into(), json!(t));
            }
        }
        let now = now_rfc3339();
        m.entry("created").or_insert_with(|| json!({ "when": now }));
        m.insert("modified".into(), json!({ "when": now }));
        m.insert(
            "producer".into(),
            json!({
                "application": { "name": "ZLock Vault", "version": env!("CARGO_PKG_VERSION"), "url": "https://github.com/PsyGioX/zlock" },
                "core": { "name": "zlock_core", "version": env!("CARGO_PKG_VERSION"), "url": "https://github.com/PsyGioX/zlock" },
            }),
        );
        check_manifest(&self.manifest)
    }

    fn check(&self) -> Result<()> {
        if self.files.len() + 1 > MAX_ENTRIES {
            bail!(tr!(
                "too many files in the document",
                "в документе слишком много файлов"
            ));
        }
        let total: u64 = self.files.values().map(|v| v.len() as u64).sum();
        if total > MAX_TOTAL {
            bail!(tr!("the document is too large", "документ слишком большой"));
        }
        let mut seen = HashSet::new();
        for k in self.files.keys() {
            if validate_path(k)? != *k || k == MANIFEST || !seen.insert(k.to_lowercase()) {
                bail!(tr!(
                    "duplicate or invalid path: {k}",
                    "повторяющийся или недопустимый путь: {k}"
                ));
            }
        }
        Ok(())
    }
}

// ---------- чтение ----------

fn bounded_read(r: &mut impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    r.take(limit + 1).read_to_end(&mut v)?;
    if v.len() as u64 > limit {
        bail!(tr!(
            "the document exceeds the size limit",
            "документ превышает предел размера"
        ));
    }
    Ok(v)
}

/// Читает обычный (незащищённый) MDZip / .zmd.
pub fn read_zip(path: &Path) -> Result<Document> {
    let mut za = ZipArchive::new(File::open(path)?).context(tr!("not a ZIP file", "это не ZIP-файл"))?;
    if za.len() > MAX_ENTRIES {
        bail!(tr!("too many entries in the archive", "в архиве слишком много записей"));
    }
    let mut doc = Document::default();
    let mut manifest: Option<Vec<u8>> = None;
    let mut keys = HashSet::new();
    let mut budget = MAX_TOTAL;
    for i in 0..za.len() {
        let (name, is_dir, encrypted, symlink, size, csize) = {
            let f = za.by_index_raw(i)?;
            (
                f.name()?.into_owned(),
                f.is_dir(),
                f.encrypted(),
                f.is_symlink(),
                f.size(),
                f.compressed_size(),
            )
        };
        if is_dir {
            continue;
        }
        if encrypted {
            bail!(tr!(
                "this ZIP is password-encrypted, not a plain .zmd (open it with ZLock as an archive)",
                "этот ZIP зашифрован паролем и не является обычным .zmd (откройте его как архив)"
            ));
        }
        if symlink {
            bail!(tr!(
                "symbolic links are not allowed: {name}",
                "символические ссылки недопустимы: {name}"
            ));
        }
        let p = validate_path(&name)?;
        if !keys.insert(p.to_lowercase()) {
            bail!(tr!("duplicate path: {p}", "повторяющийся путь: {p}"));
        }
        if size > 1024 * 1024 && csize > 0 && size / csize > MAX_RATIO {
            bail!(tr!(
                "suspicious compression ratio: {p}",
                "подозрительная степень сжатия: {p}"
            ));
        }
        let mut f = za.by_index(i)?;
        let data = bounded_read(&mut f, budget)?;
        budget -= data.len() as u64;
        if p == MANIFEST {
            manifest = Some(data);
        } else {
            doc.files.insert(p, data);
        }
    }
    if let Some(m) = manifest {
        let v: Value = serde_json::from_slice(&m)
            .context(tr!("manifest.json is not valid JSON", "manifest.json — неверный JSON"))?;
        doc.manifest = v.as_object().cloned().ok_or_else(|| {
            anyhow!(tr!(
                "manifest.json must be an object",
                "manifest.json должен быть объектом"
            ))
        })?;
        check_manifest(&doc.manifest)?;
    }
    for k in doc.files.keys() {
        if doc.files.keys().any(|o| o.starts_with(&format!("{k}/"))) {
            bail!(tr!(
                "a file and a folder share the path {k}",
                "файл и папка с одним путём {k}"
            ));
        }
    }
    doc.entry()?; // документ без понятной точки входа не открываем
    Ok(doc)
}

/// Читает набор файлов из папки (`manifest.json`, `index.md`, `images/…`).
pub fn read_tree(dir: &Path) -> Result<Document> {
    let mut doc = Document::default();
    let mut manifest = None;
    let mut keys = HashSet::new();
    for e in WalkDir::new(dir).follow_links(false).sort_by_file_name() {
        let e = e?;
        if e.path() == dir || e.file_type().is_dir() {
            continue;
        }
        if !e.file_type().is_file() {
            bail!(tr!(
                "links and special files are not allowed: {}",
                "ссылки и особые файлы недопустимы: {}",
                e.path().display()
            ));
        }
        let rel = e
            .path()
            .strip_prefix(dir)?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let p = validate_path(&rel)?;
        if !keys.insert(p.to_lowercase()) {
            bail!(tr!("duplicate path: {p}", "повторяющийся путь: {p}"));
        }
        let data = bounded_read(&mut File::open(e.path())?, MAX_TOTAL)?;
        if p == MANIFEST {
            manifest = Some(data);
        } else {
            doc.files.insert(p, data);
        }
        if keys.len() > MAX_ENTRIES {
            bail!(tr!("too many files", "слишком много файлов"));
        }
    }
    if let Some(m) = manifest {
        let v: Value = serde_json::from_slice(&m)
            .context(tr!("manifest.json is not valid JSON", "manifest.json — неверный JSON"))?;
        doc.manifest = v.as_object().cloned().ok_or_else(|| {
            anyhow!(tr!(
                "manifest.json must be an object",
                "manifest.json должен быть объектом"
            ))
        })?;
        check_manifest(&doc.manifest)?;
    }
    Ok(doc)
}

/// Записывает документ в пустую (или несуществующую) папку.
pub fn write_tree(doc: &Document, dir: &Path) -> Result<()> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        bail!(tr!("the folder is not empty: {}", "папка не пуста: {}", dir.display()));
    }
    create_private_dir(dir)?;
    let put = |name: &str, data: &[u8]| -> Result<()> {
        let p = dir.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, data)?;
        Ok(())
    };
    if !doc.manifest.is_empty() {
        put(MANIFEST, &serde_json::to_vec_pretty(&doc.manifest)?)?;
    }
    for (k, v) in &doc.files {
        put(k, v)?;
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    Ok(())
}

/// Временная папка, которая удаляется при выходе из области видимости.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let p = std::env::temp_dir().join(format!("zlock-zmd-{:016x}", OsRng.next_u64()));
        create_private_dir(&p)?;
        Ok(Self(p))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------- запись ----------

/// Параметры защиты `.zmd` (пустые факторы — обычный MDZip без шифрования).
#[derive(Default)]
pub struct Protection {
    pub factors: Factors,
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub recipient: Option<PathBuf>,
    pub for_hwid: Option<String>,
    pub allow_weak: bool,
}

impl Protection {
    pub fn is_on(&self) -> bool {
        self.factors.any() || self.recipient.is_some() || self.for_hwid.is_some()
    }
}

/// Добавляет `.zmd`, если у пути нет расширения `.zmd`/`.mdz`.
pub fn output_path(p: &Path) -> PathBuf {
    let ok = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(EXT) || e.eq_ignore_ascii_case("mdz"));
    if ok {
        p.to_path_buf()
    } else {
        let mut s = p.as_os_str().to_owned();
        s.push(format!(".{EXT}"));
        PathBuf::from(s)
    }
}

fn write_zip_file(doc: &Document, out: &Path) -> Result<()> {
    let mut zip = ZipWriter::new(File::create(out)?);
    let opts: FileOptions<()> = FileOptions::default().compression_method(CompressionMethod::Deflated);
    zip.start_file(MANIFEST, opts)?;
    zip.write_all(&serde_json::to_vec_pretty(&doc.manifest)?)?;
    let entry = doc.entry()?;
    let mut names: Vec<&String> = doc.files.keys().collect();
    names.sort_by_key(|n| (**n != entry, (*n).clone()));
    for n in names {
        zip.start_file(n, opts)?;
        zip.write_all(&doc.files[n])?;
    }
    zip.finish()?.sync_all()?;
    Ok(())
}

fn move_file(from: &Path, to: &Path) -> Result<()> {
    if fs::rename(from, to).is_err() {
        fs::copy(from, to)?;
        fs::remove_file(from)?;
    }
    Ok(())
}

/// Сохраняет документ: обычный MDZip или (при `prot`) защищённый ZLOCK. Возвращает итоговый путь.
pub fn save(doc: &mut Document, out: &Path, prot: Option<Protection>, force: bool) -> Result<PathBuf> {
    doc.check()?;
    doc.finalize_manifest()?;
    let out = output_path(out);
    if out.exists() && !force {
        bail!(tr!(
            "{} already exists (allow overwriting)",
            "{} уже существует (разрешите перезапись)",
            out.display()
        ));
    }
    let tmp_dir = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staged = tmp_dir.join(format!(".zlock-zmd-{:08x}.tmp", OsRng.next_u32()));
    let result = (|| -> Result<()> {
        match prot.filter(Protection::is_on) {
            None => write_zip_file(doc, &staged),
            Some(p) => {
                let scratch = Scratch::new()?;
                let tree = scratch.0.join("tree");
                write_tree(doc, &tree)?;
                let inputs: Vec<PathBuf> = fs::read_dir(&tree)?
                    .map(|e| e.map(|e| e.path()))
                    .collect::<Result<_, _>>()?;
                let f = Factors {
                    hw: p.factors.hw || p.for_hwid.is_some(),
                    pq: p.recipient.is_some(),
                    ..p.factors
                };
                let made = archive::pack(PackOpts {
                    inputs,
                    output: scratch.0.join("doc"),
                    factors: f,
                    phrase: p.phrase,
                    password: p.password,
                    recipient: p.recipient,
                    for_hwid: p.for_hwid,
                    allow_weak: p.allow_weak,
                    force: true,
                    format: Format::Zlock,
                    sha256: false,
                })?;
                move_file(&made, &staged)
            }
        }
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    if force && out.exists() {
        let _ = fs::remove_file(&out);
    }
    if let Err(e) = move_file(&staged, &out) {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    Ok(out)
}

// ---------- открытие ----------

/// Защищён ли файл (нужны ли данные для открытия).
pub fn is_protected(path: &Path) -> Result<bool> {
    match archive::detect(path)? {
        Kind::Zlock(_) => Ok(true),
        Kind::Plain { encrypted: false } => Ok(false),
        _ => bail!(tr!(
            "this is not a .zmd document (not a plain MDZip and not a ZLOCK container)",
            "это не документ .zmd (ни обычный MDZip, ни контейнер ZLOCK)"
        )),
    }
}

/// Открывает документ; для защищённого нужны `creds`.
pub fn load(path: &Path, creds: Credentials) -> Result<Document> {
    if !is_protected(path)? {
        return read_zip(path);
    }
    let scratch = Scratch::new()?;
    let dest = scratch.0.join("tree");
    archive::unpack_with_credentials(path, &dest, creds)?;
    let doc = read_tree(&dest)?;
    doc.entry()?;
    Ok(doc)
}

// ---------- Markdown → HTML ----------

fn mime(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "avif" => "image/avif",
        _ => "application/octet-stream",
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n =
            (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

/// Параметры отрисовки.
pub struct RenderOpts<'a> {
    /// Путь документа в архиве (для относительных ссылок).
    pub entry: &'a str,
    /// Ресурсы; с ними картинки встраиваются как `data:`-URI. Без них — путь от корня (`/images/a.png`).
    pub assets: Option<&'a BTreeMap<String, Vec<u8>>>,
}

fn safe_link(url: &str) -> bool {
    let l = url.trim().to_ascii_lowercase();
    !has_scheme(&l) || l.starts_with("http:") || l.starts_with("https:") || l.starts_with("mailto:")
}

/// Безопасный HTML: «сырой» HTML из Markdown экранируется, опасные схемы ссылок убираются,
/// внешние картинки не загружаются.
pub fn render_html(md: &str, o: &RenderOpts) -> String {
    let opts =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS | Options::ENABLE_FOOTNOTES;
    let events = Parser::new_ext(md, opts).map(|ev| match ev {
        Event::Html(h) | Event::InlineHtml(h) => Event::Text(h),
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Link {
            link_type,
            dest_url: if safe_link(&dest_url) {
                dest_url
            } else {
                CowStr::from("#")
            },
            title,
            id,
        }),
        Event::Start(Tag::Image {
            link_type,
            dest_url,
            title,
            id,
        }) => {
            let url = match resolve_link(o.entry, &dest_url) {
                Some(p) => match o.assets {
                    Some(a) => a
                        .get(&p)
                        .map(|d| format!("data:{};base64,{}", mime(&p), b64(d)))
                        .unwrap_or_default(),
                    None => format!(
                        "/{}",
                        p.split('/').map(percent_encode_segment).collect::<Vec<_>>().join("/")
                    ),
                },
                None => String::new(),
            };
            Event::Start(Tag::Image {
                link_type,
                dest_url: url.into(),
                title,
                id,
            })
        }
        e => e,
    });
    let mut out = String::new();
    html::push_html(&mut out, events);
    out
}

/// Самостоятельная HTML-страница (без скриптов и внешних загрузок).
pub fn html_page(title: &str, body: &str) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{}</title>\n<style>{CSS}</style></head>\n\
         <body><main>\n{body}</main></body></html>\n",
        esc(title)
    )
}

pub const CSS: &str = "body{margin:0;font:16px/1.6 system-ui,sans-serif;color:#222;background:#fff}\
main{max-width:46rem;margin:0 auto;padding:1.5rem}img{max-width:100%}pre{background:#f4f4f4;padding:.8rem;overflow:auto;border-radius:6px}\
code{font-family:ui-monospace,monospace;background:#f4f4f4;padding:.1em .3em;border-radius:4px}pre code{padding:0;background:none}\
blockquote{margin:1em 0;padding:.1em 1em;border-left:4px solid #bbb;color:#555}table{border-collapse:collapse}th,td{border:1px solid #ccc;padding:.3em .6em}\
@media(prefers-color-scheme:dark){body{background:#1e1e1e;color:#ddd}pre,code{background:#2b2b2b}blockquote{color:#aaa;border-color:#555}th,td{border-color:#555}a{color:#78aeed}}";

/// Готовая страница документа с встроенными картинками.
pub fn render_document(doc: &Document) -> Result<String> {
    let entry = doc.entry()?;
    let body = render_html(
        &doc.markdown()?,
        &RenderOpts {
            entry: &entry,
            assets: Some(&doc.files),
        },
    );
    Ok(html_page(&doc.title(), &body))
}

// ---------- Markdown → блоки (для нативного просмотра без веб-движка) ----------

/// Разбирает Markdown в плоский список блоков для нативного просмотра (WinUI и др.).
/// Блок: {"kind": heading|para|code|rule|item|row, "level", "indent", "quote", "marker",
/// "header", "runs": [{"text","bold","italic","strike","code","link","image"}]}.
/// Картинки (`image`) — путь внутри документа после разбора ссылки; внешние адреса не загружаются.
pub fn render_blocks(md: &str, entry: &str) -> Vec<Value> {
    use pulldown_cmark::{HeadingLevel, TagEnd};
    struct B {
        kind: &'static str,
        level: u8,
        indent: usize,
        quote: bool,
        marker: String,
        header: bool,
        runs: Vec<Value>,
    }
    fn flush(out: &mut Vec<Value>, cur: &mut Option<B>) {
        if let Some(b) = cur.take() {
            if !b.runs.is_empty() || b.kind == "rule" || !b.marker.is_empty() {
                out.push(json!({
                    "kind": b.kind, "level": b.level, "indent": b.indent, "quote": b.quote,
                    "marker": b.marker, "header": b.header, "runs": b.runs
                }));
            }
        }
    }
    let opts =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS | Options::ENABLE_FOOTNOTES;
    let mut out = Vec::new();
    let mut cur: Option<B> = None;
    let (mut bold, mut italic, mut strike, mut quote) = (0u32, 0u32, 0u32, 0u32);
    let mut link: Vec<String> = Vec::new();
    let mut lists: Vec<Option<u64>> = Vec::new();
    let mut image: Option<(String, String)> = None;
    let mut in_code = false;
    macro_rules! begin {
        ($kind:expr, $level:expr) => {{
            flush(&mut out, &mut cur);
            cur = Some(B {
                kind: $kind,
                level: $level,
                indent: lists.len().saturating_sub(1),
                quote: quote > 0,
                marker: String::new(),
                header: false,
                runs: vec![],
            });
        }};
    }
    macro_rules! run {
        ($text:expr, $code:expr) => {{
            if cur.is_none() {
                begin!("para", 0);
            }
            if let Some(b) = cur.as_mut() {
                b.runs.push(json!({
                    "text": $text, "bold": bold > 0, "italic": italic > 0, "strike": strike > 0,
                    "code": $code, "link": link.last(), "image": Value::Null
                }));
            }
        }};
    }
    for ev in Parser::new_ext(md, opts) {
        if let Some((alt, _)) = image.as_mut() {
            match &ev {
                Event::Text(t) | Event::Code(t) => alt.push_str(t),
                Event::End(TagEnd::Image) => {
                    let (alt, dest) = image.take().unwrap_or_default();
                    if cur.is_none() {
                        begin!("para", 0);
                    }
                    let path = resolve_link(entry, &dest);
                    if let Some(b) = cur.as_mut() {
                        b.runs.push(json!({
                            "text": alt, "bold": false, "italic": false, "strike": false,
                            "code": false, "link": Value::Null, "image": path
                        }));
                    }
                }
                _ => {}
            }
            continue;
        }
        match ev {
            Event::Start(Tag::Heading { level, .. }) => {
                let n = match level {
                    HeadingLevel::H1 => 1,
                    HeadingLevel::H2 => 2,
                    HeadingLevel::H3 => 3,
                    _ => 4,
                };
                begin!("heading", n);
            }
            Event::Start(Tag::Paragraph) => {
                let reuse = matches!(&cur, Some(b) if b.kind == "item" && b.runs.is_empty());
                if !reuse {
                    begin!("para", 0);
                }
            }
            Event::End(
                TagEnd::Paragraph | TagEnd::Heading(_) | TagEnd::Item | TagEnd::TableRow | TagEnd::TableHead,
            ) => flush(&mut out, &mut cur),
            Event::Start(Tag::BlockQuote(_)) => quote += 1,
            Event::End(TagEnd::BlockQuote(_)) => quote = quote.saturating_sub(1),
            Event::Start(Tag::CodeBlock(_)) => {
                begin!("code", 0);
                in_code = true;
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code = false;
                if let Some(b) = cur.as_mut() {
                    if let Some(last) = b.runs.last_mut() {
                        if let Some(t) = last["text"].as_str() {
                            last["text"] = json!(t.trim_end_matches('\n'));
                        }
                    }
                }
                flush(&mut out, &mut cur);
            }
            Event::Start(Tag::List(first)) => {
                flush(&mut out, &mut cur);
                lists.push(first);
            }
            Event::End(TagEnd::List(_)) => {
                flush(&mut out, &mut cur);
                lists.pop();
            }
            Event::Start(Tag::Item) => {
                begin!("item", 0);
                let marker = match lists.last_mut() {
                    Some(Some(n)) => {
                        let m = format!("{n}. ");
                        *n += 1;
                        m
                    }
                    _ => "• ".to_owned(),
                };
                if let Some(b) = cur.as_mut() {
                    b.marker = marker;
                }
            }
            Event::TaskListMarker(done) => {
                if let Some(b) = cur.as_mut() {
                    b.marker = if done { "☑ " } else { "☐ " }.to_owned();
                }
            }
            Event::Start(Tag::Table(_)) => flush(&mut out, &mut cur),
            Event::Start(Tag::TableHead) => {
                begin!("row", 0);
                if let Some(b) = cur.as_mut() {
                    b.header = true;
                }
            }
            Event::Start(Tag::TableRow) => begin!("row", 0),
            Event::End(TagEnd::TableCell) => run!("  │  ", false),
            Event::Start(Tag::Emphasis) => italic += 1,
            Event::End(TagEnd::Emphasis) => italic = italic.saturating_sub(1),
            Event::Start(Tag::Strong) => bold += 1,
            Event::End(TagEnd::Strong) => bold = bold.saturating_sub(1),
            Event::Start(Tag::Strikethrough) => strike += 1,
            Event::End(TagEnd::Strikethrough) => strike = strike.saturating_sub(1),
            Event::Start(Tag::Link { dest_url, .. }) => link.push(dest_url.to_string()),
            Event::End(TagEnd::Link) => {
                link.pop();
            }
            Event::Start(Tag::Image { dest_url, .. }) => image = Some((String::new(), dest_url.to_string())),
            Event::Text(t) => {
                if in_code {
                    run!(t.to_string(), true)
                } else {
                    run!(t.to_string(), false)
                }
            }
            Event::Code(t) => run!(t.to_string(), true),
            Event::Html(t) | Event::InlineHtml(t) => run!(t.to_string(), false),
            Event::SoftBreak => run!(" ", false),
            Event::HardBreak => run!("\n", false),
            Event::Rule => {
                begin!("rule", 0);
                flush(&mut out, &mut cur);
            }
            _ => {}
        }
    }
    flush(&mut out, &mut cur);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zlock-zmdtest-{tag}-{:08x}", OsRng.next_u32()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample() -> Document {
        let mut d = Document::new("Привет");
        d.set_markdown("# Привет\n\nТекст ![лого](images/my%20logo.png)\n")
            .unwrap();
        d.add_asset("images/my logo.png", vec![1, 2, 3, 4]).unwrap();
        d.manifest.insert("x-custom".into(), json!({"keep": true}));
        d
    }

    #[test]
    fn path_rules() {
        for ok in ["index.md", "images/a.png", "папка/файл.md", "a b/c.txt"] {
            validate_path(ok).unwrap();
        }
        for bad in [
            "", "/a", "a/", "a//b", "../a", "a/../b", "./a", "a\\b", "a:b", "a*b", "a\nb", "a/./b",
        ] {
            assert!(validate_path(bad).is_err(), "{bad:?}");
        }
        // NFC: «й» из двух кодовых точек приводится к одной
        assert_eq!(validate_path("и\u{306}.md").unwrap(), "й.md");
    }

    #[test]
    fn links() {
        assert_eq!(
            resolve_link("index.md", "images/a.png").as_deref(),
            Some("images/a.png")
        );
        assert_eq!(
            resolve_link("docs/a.md", "../images/a%20b.png?x=1#f").as_deref(),
            Some("images/a b.png")
        );
        for none in [
            "https://x/a.png",
            "#top",
            "/etc/passwd",
            "../../x.png",
            "a\\b.png",
            "a%2Fb.png",
            "javascript:alert(1)",
            "",
        ] {
            assert!(resolve_link("a.md", none).is_none(), "{none}");
        }
        assert!(resolve_link("index.md", "../x.png").is_none());
    }

    #[test]
    fn entry_resolution() {
        let mut d = Document::default();
        d.files.insert("README.md".into(), vec![]);
        assert_eq!(d.entry().unwrap(), "README.md"); // единственный файл, пусть и вспомогательный
        d.files.insert("notes.md".into(), vec![]);
        assert_eq!(d.entry().unwrap(), "notes.md"); // support-файл отложен
        d.files.insert("other.markdown".into(), vec![]);
        assert!(d.entry().is_err()); // двусмысленно — не гадаем
        d.files.insert("index.md".into(), vec![]);
        assert_eq!(d.entry().unwrap(), "index.md");
        d.manifest.insert("entryPoint".into(), json!("notes.md"));
        assert_eq!(d.entry().unwrap(), "notes.md");
        d.manifest.insert("entryPoint".into(), json!("nope.md"));
        assert!(d.entry().is_err()); // без молчаливого отката
        d.manifest.insert("entryPoint".into(), json!("../x.md"));
        assert!(d.entry().is_err());
    }

    #[test]
    fn plain_roundtrip_keeps_unknown_fields() {
        let dir = tmp("plain");
        let out = dir.join("doc");
        let mut d = sample();
        let path = save(&mut d, &out, None, false).unwrap();
        assert_eq!(path, dir.join("doc.zmd"));
        assert!(!is_protected(&path).unwrap());
        // это настоящий ZIP с manifest.json первым
        let za = ZipArchive::new(File::open(&path).unwrap()).unwrap();
        assert_eq!(za.name_for_index(0).unwrap().unwrap(), "manifest.json");
        let back = load(&path, Credentials::default()).unwrap();
        assert_eq!(back.markdown().unwrap(), d.markdown().unwrap());
        assert_eq!(back.files["images/my logo.png"], vec![1, 2, 3, 4]);
        assert_eq!(back.manifest["x-custom"], json!({"keep": true}));
        assert_eq!(back.manifest["spec"]["version"], SPEC_VERSION);
        assert_eq!(back.manifest["entryPoint"], "index.md");
        assert!(back.manifest["modified"]["when"].as_str().unwrap().ends_with('Z'));
        // перезапись только с force
        assert!(save(&mut d, &out, None, false).is_err());
        save(&mut d, &out, None, true).unwrap();
        assert!(fs::read_dir(&dir)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn protected_roundtrip() {
        let dir = tmp("prot");
        let mut d = sample();
        let prot = Protection {
            factors: Factors {
                password: true,
                ..Default::default()
            },
            password: Some(Zeroizing::new("correct-horse-battery".into())),
            ..Default::default()
        };
        let path = save(&mut d, &dir.join("secret.zmd"), Some(prot), false).unwrap();
        assert!(is_protected(&path).unwrap());
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"index")); // имена скрыты
                                                         // без пароля / с неверным — отказ
        assert!(load(&path, Credentials::default()).is_err());
        let bad = Credentials {
            password: Some(Zeroizing::new("wrong-password-1".into())),
            ..Default::default()
        };
        assert!(load(&path, bad).is_err());
        let good = Credentials {
            password: Some(Zeroizing::new("correct-horse-battery".into())),
            ..Default::default()
        };
        let back = load(&path, good).unwrap();
        assert_eq!(back.markdown().unwrap(), d.markdown().unwrap());
        assert_eq!(back.files["images/my logo.png"], vec![1, 2, 3, 4]);
        // временные папки убраны
        assert!(fs::read_dir(std::env::temp_dir()).unwrap().all(|e| {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            !n.starts_with("zlock-zmd-") || n.starts_with("zlock-zmdtest")
        }));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_hostile_zip() {
        let dir = tmp("evil");
        let mk = |name: &str| {
            let p = dir.join(format!("{}.zmd", name.replace(['/', '\\', '.'], "_")));
            let mut z = ZipWriter::new(File::create(&p).unwrap());
            let o: FileOptions<()> = FileOptions::default();
            z.start_file("index.md", o).unwrap();
            z.write_all(b"# x").unwrap();
            z.start_file(name, o).unwrap();
            z.write_all(b"evil").unwrap();
            z.finish().unwrap();
            p
        };
        for n in ["../evil.txt", "/abs.txt", "a\\b.txt", "a/../../b.txt", "INDEX.md"] {
            assert!(read_zip(&mk(n)).is_err(), "{n}");
        }
        // неверная версия спецификации
        let mut d = sample();
        d.manifest
            .insert("spec".into(), json!({"name": "mdzip", "version": "2.0.0"}));
        assert!(check_manifest(&d.manifest).is_err());
        d.manifest.insert("spec".into(), json!({"version": 5}));
        assert!(check_manifest(&d.manifest).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn html_is_sanitized_and_embeds_images() {
        let d = sample();
        let html = render_document(&d).unwrap();
        assert!(html.contains("data:image/png;base64,AQIDBA=="));
        assert!(html.contains("default-src 'none'"));
        let o = RenderOpts {
            entry: "index.md",
            assets: None,
        };
        let h = render_html("<script>alert(1)</script>\n\n[x](javascript:alert(1)) [y](https://e.com) ![e](https://e.com/a.png) ![l](images/my%20logo.png)", &o);
        assert!(!h.contains("<script>") && h.contains("&lt;script&gt;"));
        assert!(!h.contains("javascript:") && h.contains("href=\"https://e.com\""));
        assert!(!h.contains("e.com/a.png")); // внешние картинки не грузим
        assert!(h.contains("src=\"/images/my%20logo.png\""));
    }

    #[test]
    fn tree_roundtrip_and_rfc3339() {
        let dir = tmp("tree");
        let mut d = sample();
        d.finalize_manifest().unwrap();
        write_tree(&d, &dir.join("t")).unwrap();
        assert!(write_tree(&d, &dir.join("t")).is_err()); // не пустая
        let back = read_tree(&dir.join("t")).unwrap();
        assert_eq!(back.files, d.files);
        assert_eq!(back.manifest, d.manifest);
        let t = now_rfc3339();
        assert_eq!(t.len(), 20);
        assert!(t.starts_with("20"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn blocks_structure() {
        let b = render_blocks(
            "# T\n\ntext **b** [l](https://x.y)\n\n- a\n- [x] b\n\n![i](images/a%20b.png)\n\n```\ncode\n```\n",
            "index.md",
        );
        let kinds: Vec<_> = b.iter().map(|v| v["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["heading", "para", "item", "item", "para", "code"]);
        assert_eq!(b[0]["level"], 1);
        assert_eq!(b[1]["runs"][1]["bold"], true);
        assert_eq!(b[1]["runs"][3]["link"], "https://x.y");
        assert_eq!(b[3]["marker"], "☑ ");
        assert_eq!(b[4]["runs"][0]["image"], "images/a b.png");
        assert_eq!(b[5]["runs"][0]["text"], "code");
    }
}
