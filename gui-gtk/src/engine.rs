// zlock-gtk — безопасная обёртка над C-интерфейсом ядра (zlock_core::ffi)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Это тот же путь, что и у Windows-GUI (P/Invoke → zlock_*): интерфейс не дублирует логику ядра,
// а лишь передаёт параметры. Единственный `unsafe` в приложении сосредоточен здесь.
#![allow(unsafe_code)]

use serde_json::Value;
use std::ffi::{c_char, CStr, CString};
use std::ptr::{null, null_mut};
use zeroize::Zeroizing;
use zlock_core::ffi;

pub const FLAG_HW: u32 = ffi::FLAG_HW;
pub const FLAG_PHRASE: u32 = ffi::FLAG_PHRASE;
pub const FLAG_PASSWORD: u32 = ffi::FLAG_PASSWORD;
pub const FLAG_ALLOW_WEAK: u32 = ffi::FLAG_ALLOW_WEAK;
pub const FLAG_FORCE: u32 = ffi::FLAG_FORCE;
pub const FLAG_SHA256: u32 = ffi::FLAG_SHA256;

/// Ошибка ядра (уже локализованный текст).
pub type Error = String;

/// Строка C для не-секрета. Пустая строка → NULL («не задано»).
struct Text(Option<CString>);

impl Text {
    fn new(s: Option<&str>) -> Result<Self, Error> {
        match s.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self(None)),
            Some(s) => CString::new(s)
                .map(|c| Self(Some(c)))
                .map_err(|_| "string contains a NUL byte".to_owned()),
        }
    }

    /// Путь: пробелы по краям — часть имени, поэтому не обрезаем.
    fn path(s: &str) -> Result<Self, Error> {
        if s.is_empty() {
            return Ok(Self(None));
        }
        CString::new(s)
            .map(|c| Self(Some(c)))
            .map_err(|_| "path contains a NUL byte".to_owned())
    }

    fn ptr(&self) -> *const c_char {
        self.0.as_ref().map_or(null(), |c| c.as_ptr())
    }
}

/// Секрет → C-строка, которая затирается при освобождении.
struct Secret(Option<Zeroizing<Vec<u8>>>);

impl Secret {
    fn new(s: Option<&str>) -> Result<Self, Error> {
        match s.filter(|s| !s.is_empty()) {
            None => Ok(Self(None)),
            Some(s) => {
                if s.as_bytes().contains(&0) {
                    return Err("secret contains a NUL byte".to_owned());
                }
                let mut v = Vec::with_capacity(s.len() + 1);
                v.extend_from_slice(s.as_bytes());
                v.push(0);
                Ok(Self(Some(Zeroizing::new(v))))
            }
        }
    }

    fn ptr(&self) -> *const c_char {
        self.0.as_ref().map_or(null(), |v| v.as_ptr().cast())
    }
}

/// Забирает строку результата (и освобождает её через `zlock_free`).
fn take(rc: i32, p: *mut c_char) -> Result<String, Error> {
    let s = if p.is_null() {
        String::new()
    } else {
        // SAFETY: ядро возвращает валидную C-строку, выделенную через CString::into_raw.
        let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        unsafe { ffi::zlock_free(p) };
        s
    };
    if rc == 0 {
        Ok(s)
    } else {
        Err(s)
    }
}

pub fn version() -> String {
    // SAFETY: возвращается статическая строка.
    unsafe { CStr::from_ptr(ffi::zlock_version()) }
        .to_string_lossy()
        .into_owned()
}

pub fn set_language(lang: &str) {
    zlock_core::i18n::set_language(lang);
}

pub fn hwid() -> Result<String, Error> {
    let mut out = null_mut();
    let rc = unsafe { ffi::zlock_hwid(&mut out) };
    take(rc, out)
}

#[derive(Debug, Clone, Default)]
pub struct KeyPair {
    pub public: String,
    pub secret: String,
    pub id: String,
}

pub fn keygen(prefix: &str, password: &str, force: bool) -> Result<KeyPair, Error> {
    let prefix = Text::path(prefix)?;
    let pw = Secret::new(Some(password))?;
    let mut out = null_mut();
    let rc = unsafe { ffi::zlock_keygen(prefix.ptr(), pw.ptr(), i32::from(force), &mut out) };
    let v: Value = serde_json::from_str(&take(rc, out)?).map_err(|e| e.to_string())?;
    let field = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    Ok(KeyPair {
        public: field("pub"),
        secret: field("key"),
        id: field("id"),
    })
}

/// Параметры создания архива.
#[derive(Default)]
pub struct PackRequest {
    pub inputs: Vec<String>,
    pub output: String,
    pub flags: u32,
    pub format: String,
    pub for_hwid: Option<String>,
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub recipient: Option<String>,
}

pub fn pack(req: &PackRequest) -> Result<String, Error> {
    // Ядро принимает пути через '\n'; имена с переводом строки так передать нельзя.
    if req.inputs.iter().any(|p| p.contains('\n')) {
        return Err("a file name contains a line break".to_owned());
    }
    let inputs = Text::path(&req.inputs.join("\n"))?;
    let output = Text::path(&req.output)?;
    let format = Text::new(Some(&req.format))?;
    let for_hwid = Text::new(req.for_hwid.as_deref())?;
    let phrase = Secret::new(req.phrase.as_ref().map(|s| s.as_str()))?;
    let password = Secret::new(req.password.as_ref().map(|s| s.as_str()))?;
    let recipient = Text::new(req.recipient.as_deref())?;
    let mut out = null_mut();
    let rc = unsafe {
        ffi::zlock_pack(
            inputs.ptr(),
            output.ptr(),
            req.flags,
            format.ptr(),
            for_hwid.ptr(),
            phrase.ptr(),
            password.ptr(),
            recipient.ptr(),
            &mut out,
        )
    };
    take(rc, out)
}

/// Описание архива (`zlock_info`).
#[derive(Debug, Clone, Default)]
pub struct ArchiveInfo {
    pub format: String,
    pub factors: Vec<String>,
    pub kdf: String,
    pub pq_id: Option<String>,
    pub entries: Vec<String>,
    pub generic: bool,
    pub hidden: bool,
}

impl ArchiveInfo {
    fn has(&self, f: &str) -> bool {
        self.factors.iter().any(|x| x == f)
    }
    pub fn needs_hardware(&self) -> bool {
        self.has("hw")
    }
    pub fn needs_phrase(&self) -> bool {
        self.has("phrase")
    }
    pub fn needs_password(&self) -> bool {
        self.has("password")
    }
    pub fn needs_key(&self) -> bool {
        self.has("pq")
    }
}

pub fn info(archive: &str) -> Result<ArchiveInfo, Error> {
    let archive = Text::path(archive)?;
    let mut out = null_mut();
    let rc = unsafe { ffi::zlock_info(archive.ptr(), &mut out) };
    parse_info(&take(rc, out)?)
}

fn parse_info(json: &str) -> Result<ArchiveInfo, Error> {
    let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    Ok(ArchiveInfo {
        format: s("format"),
        factors: s("factors")
            .split(',')
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .map(str::to_owned)
            .collect(),
        kdf: s("kdf"),
        pq_id: v["pq_id"].as_str().map(str::to_owned),
        entries: v["entries"]
            .as_array()
            .map(|a| a.iter().filter_map(|e| e.as_str().map(str::to_owned)).collect())
            .unwrap_or_default(),
        generic: v["generic"].as_bool().unwrap_or(false),
        hidden: v["hidden"].as_bool().unwrap_or(false),
    })
}

/// Параметры распаковки.
#[derive(Default)]
pub struct UnpackRequest {
    pub archive: String,
    pub dest: String,
    pub phrase: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub key_path: Option<String>,
    pub key_password: Option<Zeroizing<String>>,
    pub verify_sha256: bool,
    pub sha256: Option<String>,
}

pub fn unpack(req: &UnpackRequest) -> Result<String, Error> {
    let archive = Text::path(&req.archive)?;
    let dest = Text::path(&req.dest)?;
    let phrase = Secret::new(req.phrase.as_ref().map(|s| s.as_str()))?;
    let password = Secret::new(req.password.as_ref().map(|s| s.as_str()))?;
    let key_path = Text::new(req.key_path.as_deref())?;
    let key_password = Secret::new(req.key_password.as_ref().map(|s| s.as_str()))?;
    let sha = Text::new(req.sha256.as_deref())?;
    let flags = if req.verify_sha256 { FLAG_SHA256 } else { 0 };
    let mut out = null_mut();
    let rc = unsafe {
        ffi::zlock_unpack(
            archive.ptr(),
            dest.ptr(),
            flags,
            phrase.ptr(),
            password.ptr(),
            key_path.ptr(),
            key_password.ptr(),
            sha.ptr(),
            &mut out,
        )
    };
    take(rc, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("zlock-gtk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pack_info_unpack_through_wrapper() {
        set_language("en");
        let d = tmp("roundtrip");
        std::fs::create_dir_all(d.join("data")).unwrap();
        std::fs::write(d.join("data/a.txt"), "привет").unwrap();
        let made = pack(&PackRequest {
            inputs: vec![d.join("data").to_string_lossy().into_owned()],
            output: d.join("x.zlock").to_string_lossy().into_owned(),
            flags: FLAG_PASSWORD | FLAG_SHA256,
            format: "zlock".into(),
            password: Some("пароль-12345".to_string().into()),
            ..Default::default()
        })
        .unwrap();
        assert!(made.ends_with("x.zlock") && d.join("x.zlock.sha256").exists());

        let i = info(&made).unwrap();
        assert!(i.needs_password() && !i.needs_key() && !i.needs_phrase());
        assert!(i.hidden && i.entries.is_empty() && !i.generic);

        // неверный пароль: ошибка и ничего не записано
        let bad = unpack(&UnpackRequest {
            archive: made.clone(),
            dest: d.join("out").to_string_lossy().into_owned(),
            password: Some("не тот".to_string().into()),
            ..Default::default()
        });
        assert!(bad.is_err() && !d.join("out").exists());

        let ok = unpack(&UnpackRequest {
            archive: made.clone(),
            dest: d.join("out").to_string_lossy().into_owned(),
            password: Some("пароль-12345".to_string().into()),
            verify_sha256: true,
            ..Default::default()
        });
        ok.unwrap();
        assert_eq!(std::fs::read_to_string(d.join("out/data/a.txt")).unwrap(), "привет");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn keygen_and_pq_archive() {
        set_language("en");
        let d = tmp("keys");
        std::fs::write(d.join("f.txt"), "pq").unwrap();
        let k = keygen(&d.join("alice").to_string_lossy(), "keypassword", false).unwrap();
        assert_eq!(k.id.len(), 16);
        assert!(std::path::Path::new(&k.public).exists() && std::path::Path::new(&k.secret).exists());

        let made = pack(&PackRequest {
            inputs: vec![d.join("f.txt").to_string_lossy().into_owned()],
            output: d.join("for_alice").to_string_lossy().into_owned(),
            format: "zlock".into(),
            recipient: Some(k.public.clone()),
            ..Default::default()
        })
        .unwrap();
        assert!(info(&made).unwrap().needs_key());
        unpack(&UnpackRequest {
            archive: made,
            dest: d.join("out").to_string_lossy().into_owned(),
            key_path: Some(k.secret),
            key_password: Some("keypassword".to_string().into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(d.join("out/f.txt")).unwrap(), "pq");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn errors_are_reported_not_crashes() {
        set_language("en");
        assert!(info("/nonexistent/archive.zlock").is_err());
        assert!(pack(&PackRequest::default()).is_err());
        assert!(!version().is_empty());
        assert!(pack(&PackRequest {
            inputs: vec!["a\nb".into()],
            output: "x".into(),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn parse_info_handles_factors() {
        let i = parse_info(
            r#"{"format":"ZLOCK3","factors":"hw,phrase,pq","kdf":"argon2id","pq_id":"ab","entries":["a","b"],"generic":false,"hidden":false}"#,
        )
        .unwrap();
        assert!(i.needs_hardware() && i.needs_phrase() && i.needs_key() && !i.needs_password());
        assert_eq!(i.entries, ["a", "b"]);
        assert_eq!(i.pq_id.as_deref(), Some("ab"));
        let g = parse_info(
            r#"{"format":"ZIP","factors":"","kdf":"","pq_id":null,"entries":[],"generic":true,"hidden":false}"#,
        )
        .unwrap();
        assert!(g.factors.is_empty() && g.generic);
    }
}
