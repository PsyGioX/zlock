// zlock-core — C-интерфейс для графической оболочки (WinUI 3 / любой P/Invoke)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Соглашения:
//  * все строки — UTF-8, завершённые нулём; NULL и "" означают «не задано»;
//  * каждая функция возвращает 0 (успех) или 1 (ошибка);
//  * в `*out` кладётся строка-результат (при успехе) или текст ошибки (при ошибке);
//    её нужно освободить через `zlock_free`;
//  * секреты копируются в `Zeroizing<String>` и затираются после использования;
//  * panic перехватывается и превращается в ошибку (в профиле НЕ должно быть panic=abort).
#![allow(unsafe_code)]

use crate::archive::{self, Credentials, PackOpts};
use crate::kdf::Factors;
use crate::tr;
use crate::{hwid, pq};
use anyhow::{anyhow, Result};
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const FLAG_HW: u32 = 1;
pub const FLAG_PHRASE: u32 = 2;
pub const FLAG_PASSWORD: u32 = 4;
pub const FLAG_ALLOW_WEAK: u32 = 8;
pub const FLAG_FORCE: u32 = 16;
/// pack: создать рядом файл `.sha256`; unpack: сверить SHA-256 архива до распаковки.
pub const FLAG_SHA256: u32 = 32;

unsafe fn text(p: *const c_char) -> Result<Option<String>> {
    if p.is_null() {
        return Ok(None);
    }
    let s = unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|_| anyhow!(tr!("string is not valid UTF-8", "строка не в UTF-8")))?;
    Ok((!s.is_empty()).then(|| s.to_owned()))
}

unsafe fn secret(p: *const c_char) -> Result<Option<Zeroizing<String>>> {
    Ok(unsafe { text(p) }?.map(Zeroizing::new))
}

unsafe fn required(p: *const c_char, name: &str) -> Result<String> {
    unsafe { text(p) }?.ok_or_else(|| anyhow!(tr!("missing parameter: {name}", "не задан параметр: {name}")))
}

fn finish(r: Result<String>, out: *mut *mut c_char) -> i32 {
    let (code, msg) = match r {
        Ok(s) => (0, s),
        Err(e) => (1, format!("{e:#}")),
    };
    if !out.is_null() {
        let c = CString::new(msg.replace('\0', " ")).unwrap_or_default();
        unsafe { *out = c.into_raw() };
    }
    code
}

fn guard(out: *mut *mut c_char, f: impl FnOnce() -> Result<String>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => finish(r, out),
        Err(_) => finish(
            Err(anyhow!(tr!(
                "internal zlock error (panic)",
                "внутренняя ошибка zlock (panic)"
            ))),
            out,
        ),
    }
}

/// Версия библиотеки (статическая строка, освобождать НЕ нужно).
#[no_mangle]
pub extern "C" fn zlock_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Sets the language of core messages: "en" (default) or "ru".
///
/// # Safety
/// `lang` is NULL or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn zlock_set_language(lang: *const c_char) {
    if let Ok(Some(l)) = unsafe { text(lang) } {
        crate::i18n::set_language(&l);
    }
}

/// Освобождает строку, полученную через `out`.
///
/// # Safety
/// `p` — NULL или указатель, ранее полученный от функции zlock_* и ещё не освобождённый.
#[no_mangle]
pub unsafe extern "C" fn zlock_free(p: *mut c_char) {
    if !p.is_null() {
        drop(unsafe { CString::from_raw(p) });
    }
}

/// HWID этой машины.
///
/// # Safety
/// `out` — NULL или валидный указатель на `char*`.
#[no_mangle]
pub unsafe extern "C" fn zlock_hwid(out: *mut *mut c_char) -> i32 {
    guard(out, hwid::hwid)
}

/// Создаёт пару ключей PREFIX.pub / PREFIX.key. Результат — JSON {"pub","key","id"}.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_keygen(
    prefix: *const c_char,
    key_password: *const c_char,
    force: i32,
    out: *mut *mut c_char,
) -> i32 {
    guard(out, || unsafe {
        let prefix = required(prefix, "prefix")?;
        let pw =
            secret(key_password)?.ok_or_else(|| anyhow!(tr!("key password is missing", "не задан пароль ключа")))?;
        let (p, k, id) = pq::keygen_files(Path::new(&prefix), &pw, force != 0)?;
        Ok(serde_json::json!({ "pub": p, "key": k, "id": id }).to_string())
    })
}

/// Создаёт архив. `inputs` — пути через '\n'. `flags` — FLAG_*.
/// `format`: "zlock" (по умолчанию), "zip", "7z", "tar.gz" — расширение результата подставляется
/// само (`a.zip` → `a.zlock`); в `*out` — итоговый путь. Кроме zlock, доступен только пароль.
/// Факторы pq определяется непустым `recipient` (путь к .pub); `for_hwid` включает hw.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zlock_pack(
    inputs: *const c_char,
    output: *const c_char,
    flags: u32,
    format: *const c_char,
    for_hwid: *const c_char,
    phrase: *const c_char,
    password: *const c_char,
    recipient: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    guard(out, || unsafe {
        let inputs: Vec<PathBuf> = required(inputs, "inputs")?
            .lines()
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect();
        let output = required(output, "output")?;
        let format_name = text(format)?.unwrap_or_default();
        let for_hwid = text(for_hwid)?;
        if format_name.eq_ignore_ascii_case("zlock4") {
            // ZLOCK4 из GUI: пароль, фраза, железо и ключ получателя (остальное — в CLI)
            let secrets = crate::v4::secrets_from(
                true,
                flags & FLAG_HW != 0 || for_hwid.is_some(),
                for_hwid.as_deref(),
                if flags & FLAG_PHRASE != 0 {
                    secret(phrase)?.as_ref().map(|s| s.as_str().to_owned())
                } else {
                    None
                }
                .as_deref(),
                if flags & FLAG_PASSWORD != 0 {
                    secret(password)?.as_ref().map(|s| s.as_str().to_owned())
                } else {
                    None
                }
                .as_deref(),
                None,
            )?;
            let created = crate::v4::pack(crate::v4::PackOpts4 {
                inputs,
                output: PathBuf::from(&output),
                force: flags & FLAG_FORCE != 0,
                secrets,
                recipients: text(recipient)?.map(PathBuf::from).into_iter().collect(),
                allow_weak: flags & FLAG_ALLOW_WEAK != 0,
                ..Default::default()
            })?;
            if flags & FLAG_SHA256 != 0 {
                crate::formats::write_sidecar(&created)?;
            }
            return Ok(created.to_string_lossy().into_owned());
        }
        let format = crate::formats::Format::parse(&format_name)?;
        let recipient = text(recipient)?.map(PathBuf::from);
        let factors = Factors {
            hw: flags & FLAG_HW != 0 || for_hwid.is_some(),
            phrase: flags & FLAG_PHRASE != 0,
            password: flags & FLAG_PASSWORD != 0,
            pq: recipient.is_some(),
        };
        let created = archive::pack(PackOpts {
            inputs,
            output: PathBuf::from(&output),
            factors,
            phrase: secret(phrase)?,
            password: secret(password)?,
            recipient,
            for_hwid,
            allow_weak: flags & FLAG_ALLOW_WEAK != 0,
            force: flags & FLAG_FORCE != 0,
            format,
            sha256: flags & FLAG_SHA256 != 0,
        })?;
        Ok(created.to_string_lossy().into_owned())
    })
}

/// Описание архива в JSON: {"format","factors","kdf","pq_id","entries":[...],"generic","hidden"}.
/// `hidden: true` (ZLOCK3) — имена и число файлов зашифрованы, `entries` пуст.
/// `generic: true` — обычный ZIP (не zlock); пароль в нём — это `password`.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_info(archive: *const c_char, out: *mut *mut c_char) -> i32 {
    guard(out, || unsafe {
        let i = archive::describe(Path::new(&required(archive, "archive")?))?;
        Ok(serde_json::json!({
            "format": i.format, "factors": i.factors, "kdf": i.kdf,
            "pq_id": i.pq_id, "entries": i.entries, "generic": i.generic, "hidden": i.hidden
        })
        .to_string())
    })
}

/// Проверяет и распаковывает архив zlock, ZIP, 7z, RAR или tar.*.
/// Нужные факторы определяются по заголовку архива (у чужих форматов — только `password`).
/// С `FLAG_SHA256` до распаковки сверяется SHA-256 архива: `sha256` — хеш или путь к `.sha256`,
/// пусто — файл `<архив>.sha256` рядом. Без флага проверка не выполняется.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_unpack(
    archive: *const c_char,
    dest: *const c_char,
    flags: u32,
    phrase: *const c_char,
    password: *const c_char,
    key_path: *const c_char,
    key_password: *const c_char,
    sha256: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    guard(out, || unsafe {
        let archive = required(archive, "archive")?;
        let dest = required(dest, "dest")?;
        archive::unpack_with_credentials(
            Path::new(&archive),
            Path::new(&dest),
            Credentials {
                phrase: secret(phrase)?,
                password: secret(password)?,
                key_path: text(key_path)?.map(PathBuf::from),
                key_password: secret(key_password)?,
                sha256: (flags & FLAG_SHA256 != 0)
                    .then(|| text(sha256))
                    .transpose()?
                    .map(Option::unwrap_or_default),
            },
        )?;
        Ok(dest)
    })
}

/// SHA-256 файла (hex, 64 символа) — например, чтобы показать или опубликовать контрольную сумму.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_sha256(path: *const c_char, out: *mut *mut c_char) -> i32 {
    guard(out, || unsafe {
        crate::formats::sha256_file(Path::new(&required(path, "path")?))
    })
}

fn zmd_info(doc: &crate::zmd::Document, protected: bool) -> Result<String> {
    Ok(serde_json::json!({
        "entry": doc.entry()?,
        "title": doc.title(),
        "protected": protected,
        "files": doc.files.keys().collect::<Vec<_>>(),
        "manifest": doc.manifest,
    })
    .to_string())
}

/// Защищён ли `.zmd` (нужны ли данные для открытия): "true" / "false".
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_zmd_is_protected(path: *const c_char, out: *mut *mut c_char) -> i32 {
    guard(out, || unsafe {
        Ok(crate::zmd::is_protected(Path::new(&required(path, "path")?))?.to_string())
    })
}

/// Создаёт в пустой (или новой) папке `dest_dir` рабочее дерево нового документа `.zmd`.
/// Результат — JSON как у `zlock_zmd_open`.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_zmd_new(dest_dir: *const c_char, title: *const c_char, out: *mut *mut c_char) -> i32 {
    guard(out, || unsafe {
        let dest = required(dest_dir, "dest_dir")?;
        let mut doc = crate::zmd::Document::new(&text(title)?.unwrap_or_default());
        doc.finalize_manifest()?;
        crate::zmd::write_tree(&doc, Path::new(&dest))?;
        zmd_info(&doc, false)
    })
}

/// Открывает `.zmd` (обычный MDZip или защищённый) и раскладывает файлы в `dest_dir`
/// (пустая или несуществующая папка). Результат — JSON
/// {"entry","title","protected","files":[...],"manifest":{...}}.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_zmd_open(
    path: *const c_char,
    dest_dir: *const c_char,
    phrase: *const c_char,
    password: *const c_char,
    key_path: *const c_char,
    key_password: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    guard(out, || unsafe {
        let path = PathBuf::from(required(path, "path")?);
        let dest = required(dest_dir, "dest_dir")?;
        let protected = crate::zmd::is_protected(&path)?;
        let doc = crate::zmd::load(
            &path,
            Credentials {
                phrase: secret(phrase)?,
                password: secret(password)?,
                key_path: text(key_path)?.map(PathBuf::from),
                key_password: secret(key_password)?,
                sha256: None,
            },
        )?;
        crate::zmd::write_tree(&doc, Path::new(&dest))?;
        zmd_info(&doc, protected)
    })
}

/// Собирает `.zmd` из рабочей папки `src_dir`. `flags` — FLAG_HW/PHRASE/PASSWORD/ALLOW_WEAK/FORCE;
/// без факторов (и без `recipient`/`for_hwid`) получается обычный MDZip. `title` (если задан)
/// записывается в манифест. В `*out` — итоговый путь.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zlock_zmd_save(
    src_dir: *const c_char,
    output: *const c_char,
    flags: u32,
    for_hwid: *const c_char,
    phrase: *const c_char,
    password: *const c_char,
    recipient: *const c_char,
    title: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    guard(out, || unsafe {
        let src = required(src_dir, "src_dir")?;
        let output = required(output, "output")?;
        let mut doc = crate::zmd::read_tree(Path::new(&src))?;
        if let Some(t) = text(title)? {
            doc.manifest.insert("title".into(), serde_json::Value::String(t));
        }
        let for_hwid = text(for_hwid)?;
        let recipient = text(recipient)?.map(PathBuf::from);
        let prot = crate::zmd::Protection {
            factors: Factors {
                hw: flags & FLAG_HW != 0 || for_hwid.is_some(),
                phrase: flags & FLAG_PHRASE != 0,
                password: flags & FLAG_PASSWORD != 0,
                pq: recipient.is_some(),
            },
            phrase: secret(phrase)?,
            password: secret(password)?,
            recipient,
            for_hwid,
            allow_weak: flags & FLAG_ALLOW_WEAK != 0,
        };
        let p = crate::zmd::save(&mut doc, Path::new(&output), Some(prot), flags & FLAG_FORCE != 0)?;
        Ok(p.to_string_lossy().into_owned())
    })
}

/// Markdown → безопасный HTML-фрагмент (тело страницы). Картинки документа даются путями
/// от корня (`/images/a.png`) — оболочка сама привязывает их к рабочей папке.
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_zmd_html(markdown: *const c_char, entry: *const c_char, out: *mut *mut c_char) -> i32 {
    guard(out, || unsafe {
        let md = text(markdown)?.unwrap_or_default();
        let entry = text(entry)?.unwrap_or_else(|| crate::zmd::DEFAULT_ENTRY.to_owned());
        Ok(crate::zmd::render_html(
            &md,
            &crate::zmd::RenderOpts {
                entry: &entry,
                assets: None,
            },
        ))
    })
}

/// Markdown → блоки для нативного просмотра (JSON-массив, см. `zmd::render_blocks`).
///
/// # Safety
/// Строковые параметры — NULL или валидные C-строки; `out` — NULL или валидный указатель.
#[no_mangle]
pub unsafe extern "C" fn zlock_zmd_blocks(markdown: *const c_char, entry: *const c_char, out: *mut *mut c_char) -> i32 {
    guard(out, || unsafe {
        let md = text(markdown)?.unwrap_or_default();
        let entry = text(entry)?.unwrap_or_else(|| crate::zmd::DEFAULT_ENTRY.to_owned());
        Ok(serde_json::Value::Array(crate::zmd::render_blocks(&md, &entry)).to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osrng::OsRng;
    use rand::Rng;
    use std::ptr::{null, null_mut};

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    fn take(rc: i32, p: *mut c_char) -> Result<String, String> {
        let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        unsafe { zlock_free(p) };
        if rc == 0 {
            Ok(s)
        } else {
            Err(s)
        }
    }

    #[test]
    fn pack_info_unpack_roundtrip() {
        let d = std::env::temp_dir().join(format!("zlock-ffi-{}", OsRng.next_u64()));
        std::fs::create_dir_all(d.join("data")).unwrap();
        std::fs::write(d.join("data/a.txt"), "привет").unwrap();
        let (inputs, req, outdir) = (
            c(d.join("data").to_str().unwrap()),
            c(d.join("x.zip").to_str().unwrap()),
            c(d.join("out").to_str().unwrap()),
        );
        let mut out = null_mut();

        let rc = unsafe {
            zlock_pack(
                inputs.as_ptr(),
                req.as_ptr(),
                FLAG_PASSWORD | FLAG_SHA256,
                null(),
                null(),
                null(),
                c("пароль-12345").as_ptr(),
                null(),
                &mut out,
            )
        };
        // запрошено x.zip, создан x.zlock — путь возвращается из вызова
        let made = take(rc, out).unwrap();
        assert!(made.ends_with("x.zlock") && d.join("x.zlock").exists() && !d.join("x.zip").exists());
        let zip = c(&made);

        let rc = unsafe { zlock_info(zip.as_ptr(), &mut out) };
        let info: serde_json::Value = serde_json::from_str(&take(rc, out).unwrap()).unwrap();
        assert_eq!(info["factors"], "password");
        assert_eq!(info["generic"], false);
        // ZLOCK3: имена и число файлов скрыты до распаковки
        assert_eq!(info["hidden"], true);
        assert_eq!(info["entries"].as_array().unwrap().len(), 0);

        let rc = unsafe {
            zlock_unpack(
                zip.as_ptr(),
                outdir.as_ptr(),
                0,
                null(),
                c("не тот").as_ptr(),
                null(),
                null(),
                null(),
                &mut out,
            )
        };
        assert!(take(rc, out).is_err());
        assert!(!d.join("out").exists());

        // SHA-256 по желанию: файл .sha256 создан по FLAG_SHA256 и совпадает с zlock_sha256
        assert!(d.join("x.zlock.sha256").exists());
        let rc = unsafe { zlock_sha256(zip.as_ptr(), &mut out) };
        let hash = take(rc, out).unwrap();
        assert!(std::fs::read_to_string(d.join("x.zlock.sha256"))
            .unwrap()
            .starts_with(&hash));

        // подмена архива: с проверкой SHA-256 отказ ДО разбора, без проверки — решает уже сам формат
        let orig = std::fs::read(d.join("x.zlock")).unwrap();
        let mut bad = orig.clone();
        let n = bad.len() / 2;
        bad[n] ^= 1;
        std::fs::write(d.join("x.zlock"), &bad).unwrap();
        let rc = unsafe {
            zlock_unpack(
                zip.as_ptr(),
                outdir.as_ptr(),
                FLAG_SHA256,
                null(),
                c("пароль-12345").as_ptr(),
                null(),
                null(),
                null(), // пусто → файл .sha256 рядом
                &mut out,
            )
        };
        assert!(take(rc, out).unwrap_err().contains("SHA-256"));
        assert!(!d.join("out").exists());
        std::fs::write(d.join("x.zlock"), &orig).unwrap();

        let rc = unsafe {
            zlock_unpack(
                zip.as_ptr(),
                outdir.as_ptr(),
                FLAG_SHA256,
                null(),
                c("пароль-12345").as_ptr(),
                null(),
                null(),
                c(&hash).as_ptr(), // явный хеш вместо файла
                &mut out,
            )
        };
        take(rc, out).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("out/data/a.txt")).unwrap(), "привет");
    }

    #[test]
    fn missing_arguments_are_errors_not_crashes() {
        let mut out = null_mut();
        let rc = unsafe { zlock_pack(null(), null(), 0, null(), null(), null(), null(), null(), &mut out) };
        assert!(take(rc, out).unwrap_err().contains("inputs"));
        let rc = unsafe { zlock_unpack(null(), null(), 0, null(), null(), null(), null(), null(), null_mut()) };
        assert_eq!(rc, 1); // out == NULL допустим
    }

    #[test]
    fn keygen_via_ffi_and_version() {
        let d = std::env::temp_dir().join(format!("zlock-ffi-k-{}", OsRng.next_u64()));
        std::fs::create_dir_all(&d).unwrap();
        let prefix = c(d.join("alice").to_str().unwrap());
        let mut out = null_mut();
        let rc = unsafe { zlock_keygen(prefix.as_ptr(), c("keypassword").as_ptr(), 0, &mut out) };
        let v: serde_json::Value = serde_json::from_str(&take(rc, out).unwrap()).unwrap();
        assert!(d.join("alice.pub").exists() && d.join("alice.key").exists());
        assert_eq!(v["id"].as_str().unwrap().len(), 16);
        assert!(unsafe { CStr::from_ptr(zlock_version()) }
            .to_str()
            .unwrap()
            .starts_with("0."));
    }

    #[test]
    fn zmd_roundtrip_via_ffi() {
        let d = std::env::temp_dir().join(format!("zlock-ffi-z-{}", OsRng.next_u64()));
        std::fs::create_dir_all(&d).unwrap();
        let work = d.join("work");
        let mut out = null_mut();
        let rc = unsafe { zlock_zmd_new(c(work.to_str().unwrap()).as_ptr(), c("Заметка").as_ptr(), &mut out) };
        let v: serde_json::Value = serde_json::from_str(&take(rc, out).unwrap()).unwrap();
        assert_eq!(v["entry"], "index.md");
        std::fs::write(work.join("index.md"), "# Заметка\n\nтекст").unwrap();
        let file = d.join("n.zmd");
        let mut out = null_mut();
        let rc = unsafe {
            zlock_zmd_save(
                c(work.to_str().unwrap()).as_ptr(),
                c(file.to_str().unwrap()).as_ptr(),
                FLAG_PASSWORD,
                null(),
                null(),
                c("пароль-12345-xyz").as_ptr(),
                null(),
                null(),
                &mut out,
            )
        };
        take(rc, out).unwrap();
        let mut out = null_mut();
        let rc = unsafe { zlock_zmd_is_protected(c(file.to_str().unwrap()).as_ptr(), &mut out) };
        assert_eq!(take(rc, out).unwrap(), "true");
        let w2 = d.join("w2");
        let mut out = null_mut();
        let rc = unsafe {
            zlock_zmd_open(
                c(file.to_str().unwrap()).as_ptr(),
                c(w2.to_str().unwrap()).as_ptr(),
                null(),
                c("пароль-12345-xyz").as_ptr(),
                null(),
                null(),
                &mut out,
            )
        };
        let v: serde_json::Value = serde_json::from_str(&take(rc, out).unwrap()).unwrap();
        assert_eq!(v["protected"], true);
        assert!(std::fs::read_to_string(w2.join("index.md")).unwrap().contains("текст"));
        let mut out = null_mut();
        let rc = unsafe { zlock_zmd_html(c("**x** <script>").as_ptr(), null(), &mut out) };
        let h = take(rc, out).unwrap();
        assert!(h.contains("<strong>x</strong>") && !h.contains("<script>"));
    }
}
