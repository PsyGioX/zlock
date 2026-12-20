// zlock — терминальный интерфейс (CLI)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT

use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::path::PathBuf;
use zeroize::Zeroizing;
use zlock_core::archive::{self, Credentials, PackOpts};
use zlock_core::formats::{self, Format};
use zlock_core::kdf::Factors;
use zlock_core::tr;
use zlock_core::{age_compat, hwid, i18n, paperkey, parity, pq, sign, v4, zmd, WATERMARK};

#[derive(Parser)]
#[command(
    name = "zlock",
    version,
    author = "PsyGioX — GitHub.com/PsyGioX",
    about = "ZIP (AES-256) protected by hardware, phrase, password and an ML-KEM-768 + X25519 post-quantum key",
    after_help = "GitHub.com/PsyGioX"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a protected archive
    Pack {
        /// Files and folders to pack
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Path of the archive to create (the extension of the chosen format is added)
        #[arg(short, long)]
        output: PathBuf,
        /// Archive format: zlock (all factors, hidden names), zlock4 (segments, zstd, several recipients, signature, threshold), zip or 7z (password only), tar.gz (no encryption)
        #[arg(short, long, default_value = "zlock", value_name = "FORMAT")]
        format: String,
        /// Also write ARCHIVE.sha256 with the archive's SHA-256 checksum
        #[arg(long)]
        sha256: bool,
        #[command(flatten)]
        factors: FactorArgs,
        /// Encrypt to the recipient's post-quantum public key (.pub); repeat for several recipients (zlock4)
        #[arg(long, value_name = "FILE.pub")]
        to: Vec<PathBuf>,
        /// Bind to another machine (its `zlock hwid` value)
        #[arg(long, value_name = "HWID")]
        for_hwid: Option<String>,
        /// zlock4: use any file (USB stick, image…) as a key factor
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// zlock4: any K of the chosen factors open the archive (needs at least 3 factors, 2 <= K < n)
        #[arg(long, value_name = "K")]
        threshold: Option<u8>,
        /// zlock4: sign the archive with your ML-DSA-65 key (.skey)
        #[arg(long, value_name = "FILE.skey")]
        sign: Option<PathBuf>,
        /// zlock4: zstd level 1-19 (0 = no compression)
        #[arg(long, default_value_t = 3, value_name = "N")]
        level: i32,
        /// zlock4: round the file size up (Padme) to hide the exact size
        #[arg(long)]
        pad: bool,
        /// zlock4: no magic bytes, nothing recognizable (open later with `unpack --stealth`); factors only
        #[arg(long)]
        stealth: bool,
        /// Allow weak hardware-only protection
        #[arg(long)]
        allow_weak: bool,
        /// Overwrite an existing archive
        #[arg(long)]
        force: bool,
    },
    /// Verify and extract .zlock, ZIP, 7z, RAR and tar (.gz .bz2 .xz .zst) archives
    Unpack {
        archive: PathBuf,
        /// Check the archive's SHA-256 before extracting: give a hash or a .sha256 file; without a value, ARCHIVE.sha256 is used
        #[arg(long, value_name = "HASH|FILE", num_args = 0..=1, default_missing_value = "")]
        sha256: Option<String>,
        /// Destination folder
        #[arg(short, long, default_value = ".")]
        dest: PathBuf,
        /// Post-quantum secret key (.key), if the archive is encrypted to a key
        #[arg(long, value_name = "FILE.key")]
        key: Option<PathBuf>,
        /// zlock4: key file used when packing
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// zlock4: require the archive to be signed by this key (.spub)
        #[arg(long, value_name = "FILE.spub")]
        verify_from: Option<PathBuf>,
        /// zlock4: extract only these files or folders (repeatable)
        #[arg(long, value_name = "PATH")]
        only: Vec<String>,
        /// zlock4 stealth archive (no magic): name the factors with --password/--phrase/--hw/--keyfile
        #[arg(long)]
        stealth: bool,
        /// age archive: file with the age secret key (AGE-SECRET-KEY-1…); without it a passphrase is asked
        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
        #[command(flatten)]
        factors: FactorArgs,
    },
    /// List files of a zlock4 archive (asks for the factors)
    List {
        archive: PathBuf,
        #[arg(long, value_name = "FILE.key")]
        key: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        #[arg(long, value_name = "FILE.spub")]
        verify_from: Option<PathBuf>,
        #[arg(long)]
        stealth: bool,
        #[command(flatten)]
        factors: FactorArgs,
    },
    /// Create a Reed-Solomon parity file ARCHIVE.par that can repair bit rot
    Protect {
        archive: PathBuf,
        /// Share of parity data, 1-50 percent
        #[arg(long, default_value_t = 10)]
        percent: u8,
        #[arg(long)]
        force: bool,
    },
    /// Check an archive against its parity file and repair it if damaged
    Repair {
        archive: PathBuf,
        /// Parity file (default: ARCHIVE.par)
        #[arg(long, value_name = "FILE.par")]
        par: Option<PathBuf>,
        /// Only check, do not modify the archive
        #[arg(long)]
        check: bool,
    },
    /// Print a secret key file as paper-friendly text (with QR code)
    PaperkeyExport {
        key: PathBuf,
        /// Also print a QR code
        #[arg(long)]
        qr: bool,
    },
    /// Restore a key file from the text printed by paperkey-export
    PaperkeyImport {
        /// Text file with the printed key
        text: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Show protection settings and entries
    Info { archive: PathBuf },
    /// Markdown documents in the .zmd format (MDZip; optionally protected like .zlock)
    Zmd {
        #[command(subcommand)]
        cmd: ZmdCmd,
    },
    /// Print the SHA-256 checksum of a file (for example, an archive)
    Sha256 { file: PathBuf },
    /// Show the HWID of this machine
    Hwid,
    /// Create an age key pair (compatible with the `age` tool); the secret key is written to FILE
    AgeKeygen {
        /// File for the secret key (AGE-SECRET-KEY-1…)
        #[arg(short, long)]
        out: PathBuf,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Pack into tar.gz and encrypt in the standard age format (readable by `age`/`rage`)
    AgePack {
        /// Files and folders to pack
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output file (.tar.gz.age is added unless it ends with .age)
        #[arg(short, long)]
        out: PathBuf,
        /// Recipient: age1… public key or a file with one (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Encrypt with a passphrase (scrypt) instead of recipients
        #[arg(long)]
        passphrase: bool,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Create a post-quantum key pair (PREFIX.pub and PREFIX.key)
    Keygen {
        /// Key file name prefix (no extension)
        #[arg(short, long)]
        out: PathBuf,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
        /// Create a signing key pair (PREFIX.spub and PREFIX.skey, ML-DSA-65) instead
        #[arg(long)]
        sign: bool,
    },
}

#[derive(Subcommand)]
enum ZmdCmd {
    /// Create an empty .zmd document
    New {
        /// Document file (.zmd is added)
        out: PathBuf,
        /// Document title
        #[arg(short, long, default_value = "Untitled")]
        title: String,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Build a .zmd from a Markdown file or a folder (index.md, images/…)
    #[command(name = "pack")]
    ZmdPack {
        /// A .md file or a folder with the document
        src: PathBuf,
        /// Document file (.zmd is added)
        #[arg(short, long)]
        out: PathBuf,
        /// Document title (overrides the manifest)
        #[arg(short, long)]
        title: Option<String>,
        #[command(flatten)]
        factors: FactorArgs,
        /// Encrypt to the recipient's post-quantum public key (.pub)
        #[arg(long, value_name = "FILE.pub")]
        to: Option<PathBuf>,
        /// Bind to another machine (its `zlock hwid` value)
        #[arg(long, value_name = "HWID")]
        for_hwid: Option<String>,
        /// Allow weak hardware-only protection
        #[arg(long)]
        allow_weak: bool,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Extract a .zmd document into a folder
    #[command(name = "unpack")]
    ZmdUnpack {
        file: PathBuf,
        /// Destination folder
        #[arg(short, long, default_value = ".")]
        dest: PathBuf,
        /// Post-quantum secret key (.key), if the document is encrypted to a key
        #[arg(long, value_name = "FILE.key")]
        key: Option<PathBuf>,
    },
    /// Show title, entry file and files of a .zmd document
    #[command(name = "info")]
    ZmdInfo {
        file: PathBuf,
        /// Post-quantum secret key (.key), if the document is encrypted to a key
        #[arg(long, value_name = "FILE.key")]
        key: Option<PathBuf>,
    },
    /// Render a .zmd document to a standalone HTML page
    #[command(name = "html")]
    ZmdHtml {
        file: PathBuf,
        /// HTML file to write (default: next to the document)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Post-quantum secret key (.key), if the document is encrypted to a key
        #[arg(long, value_name = "FILE.key")]
        key: Option<PathBuf>,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args)]
struct FactorArgs {
    /// Bind to the hardware of this machine
    #[arg(long)]
    hw: bool,
    /// Protect with a secret phrase
    #[arg(long)]
    phrase: bool,
    /// Protect with a password
    #[arg(long)]
    password: bool,
}

/// Значение берётся из переменной окружения (для скриптов) или скрытым вводом.
fn ask(prompt: &str, env: &str, confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var(env) {
        eprintln!(
            "{}",
            tr!(
                "⚠ {env} was read from the environment (visible to this user's processes)",
                "⚠ {env} взят из окружения (виден процессам этого пользователя)"
            )
        );
        return Ok(Zeroizing::new(v));
    }
    let a = Zeroizing::new(rpassword::prompt_password(prompt)?);
    if a.is_empty() {
        bail!(tr!("an empty value is not allowed", "пустое значение недопустимо"));
    }
    if confirm && *Zeroizing::new(rpassword::prompt_password(&tr!("Repeat: ", "Повторите: "))?) != *a {
        bail!(tr!("the values do not match", "значения не совпадают"));
    }
    Ok(a)
}

const HELP_RU: &[(&str, &str)] = &[
    (
        "ZIP (AES-256) protected by hardware, phrase, password and an ML-KEM-768 + X25519 post-quantum key",
        "ZIP (AES-256) с защитой по железу, фразе, паролю и постквантовым ключом ML-KEM-768 + X25519",
    ),
    ("Create a protected archive", "Создать защищённый архив"),
    ("Files and folders to pack", "Файлы и папки для упаковки"),
    (
        "Path of the archive to create (the extension of the chosen format is added)",
        "Путь к создаваемому архиву (расширение выбранного формата добавится само)",
    ),
    (
        "Encrypt to the recipient's post-quantum public key (.pub)",
        "Зашифровать на постквантовый публичный ключ получателя (.pub)",
    ),
    (
        "Bind to another machine (its `zlock hwid` value)",
        "Привязать к другой машине (значение `zlock hwid`, полученное на ней)",
    ),
    (
        "Allow weak hardware-only protection",
        "Разрешить слабую защиту только по железу",
    ),
    ("Overwrite an existing archive", "Перезаписать существующий архив"),
    (
        "Archive format: zlock (all factors, hidden names), zip or 7z (password only), tar.gz (no encryption)",
        "Формат архива: zlock (все факторы, скрытые имена), zip или 7z (только пароль), tar.gz (без шифрования)",
    ),
    (
        "Also write ARCHIVE.sha256 with the archive's SHA-256 checksum",
        "Дополнительно записать ARCHIVE.sha256 с контрольной суммой SHA-256 архива",
    ),
    (
        "Check the archive's SHA-256 before extracting: give a hash or a .sha256 file; without a value, ARCHIVE.sha256 is used",
        "Сверить SHA-256 архива до распаковки: укажите хеш или файл .sha256; без значения берётся ARCHIVE.sha256",
    ),
    (
        "Print the SHA-256 checksum of a file (for example, an archive)",
        "Показать контрольную сумму SHA-256 файла (например, архива)",
    ),
    (
        "Verify and extract .zlock, ZIP, 7z, RAR and tar (.gz .bz2 .xz .zst) archives",
        "Проверить и распаковать архивы .zlock, ZIP, 7z, RAR и tar (.gz .bz2 .xz .zst)",
    ),
    ("Destination folder", "Папка назначения"),
    (
        "Post-quantum secret key (.key), if the archive is encrypted to a key",
        "Секретный постквантовый ключ (.key), если архив зашифрован на ключ",
    ),
    (
        "Show protection settings and entries",
        "Показать параметры защиты и список записей",
    ),
    ("Show the HWID of this machine", "Показать HWID этой машины"),
    (
        "Create a post-quantum key pair (PREFIX.pub and PREFIX.key)",
        "Создать постквантовую пару ключей (PREFIX.pub и PREFIX.key)",
    ),
    (
        "Key file name prefix (no extension)",
        "Префикс имени файлов ключа (без расширения)",
    ),
    ("Overwrite existing files", "Перезаписать существующие файлы"),
    (
        "Markdown documents in the .zmd format (MDZip; optionally protected like .zlock)",
        "Документы Markdown в формате .zmd (MDZip; по желанию с защитой как у .zlock)",
    ),
    ("Create an empty .zmd document", "Создать пустой документ .zmd"),
    ("Document file (.zmd is added)", "Файл документа (.zmd добавится сам)"),
    ("Document title", "Заголовок документа"),
    ("Overwrite an existing file", "Перезаписать существующий файл"),
    (
        "Build a .zmd from a Markdown file or a folder (index.md, images/…)",
        "Собрать .zmd из файла Markdown или папки (index.md, images/…)",
    ),
    ("A .md file or a folder with the document", "Файл .md или папка с документом"),
    (
        "Document title (overrides the manifest)",
        "Заголовок документа (заменяет заданный в манифесте)",
    ),
    (
        "Encrypt to the recipient's post-quantum public key (.pub)",
        "Зашифровать на постквантовый публичный ключ получателя (.pub)",
    ),
    ("Extract a .zmd document into a folder", "Распаковать документ .zmd в папку"),
    (
        "Post-quantum secret key (.key), if the document is encrypted to a key",
        "Секретный постквантовый ключ (.key), если документ зашифрован на ключ",
    ),
    (
        "Show title, entry file and files of a .zmd document",
        "Показать заголовок, главный файл и файлы документа .zmd",
    ),
    (
        "Render a .zmd document to a standalone HTML page",
        "Преобразовать документ .zmd в самостоятельную HTML-страницу",
    ),
    (
        "HTML file to write (default: next to the document)",
        "Записываемый HTML-файл (по умолчанию рядом с документом)",
    ),
    ("Bind to the hardware of this machine", "Привязка к железу этой машины"),
    ("Protect with a secret phrase", "Защита секретной фразой"),
    ("Protect with a password", "Защита паролем"),
];

fn russian(text: Option<&clap::builder::StyledStr>) -> Option<&'static str> {
    let en = text?.to_string();
    HELP_RU.iter().find(|(e, _)| *e == en).map(|(_, ru)| *ru)
}

fn localize(mut c: clap::Command) -> clap::Command {
    if let Some(ru) = russian(c.get_about()) {
        c = c.about(ru).long_about(None);
    }
    c = c.mut_args(|a| match russian(a.get_help()) {
        Some(ru) => a.help(ru).long_help(None),
        None => a,
    });
    let names: Vec<String> = c.get_subcommands().map(|s| s.get_name().to_owned()).collect();
    for name in names {
        c = c.mut_subcommand(name, localize);
    }
    c
}

fn parse() -> Cli {
    let mut command = Cli::command();
    if i18n::is_russian() {
        command = localize(command);
    }
    Cli::from_arg_matches(&command.get_matches()).unwrap_or_else(|e| e.exit())
}

/// Необязательный секрет: пустой ввод = «нет» (для пороговых архивов).
fn ask_opt(prompt: &str, env: &str) -> Result<Option<Zeroizing<String>>> {
    if let Ok(v) = std::env::var(env) {
        return Ok((!v.is_empty()).then(|| Zeroizing::new(v)));
    }
    let a = Zeroizing::new(rpassword::prompt_password(prompt)?);
    Ok((!a.is_empty()).then_some(a))
}

fn v4_creds(
    archive: &std::path::Path,
    key: Option<PathBuf>,
    keyfile: Option<PathBuf>,
    verify_from: Option<PathBuf>,
    stealth: bool,
    fa: &FactorArgs,
) -> Result<v4::Creds4> {
    // что спрашивать: из открытого заголовка или из флагов (stealth — заголовка не видно)
    let (hw, phrase_w, pw_w, kf_w, key_w, optional) = if stealth {
        (fa.hw, fa.phrase, fa.password, keyfile.is_some(), false, false)
    } else {
        let s = v4::summary(archive)?;
        eprintln!(
            "{}",
            tr!(
                "Required factors: {} (mode: {})",
                "Требуемые факторы: {} (режим: {})",
                s.factors,
                s.mode
            )
        );
        let has = |n: &str| s.factors.split(',').any(|f| f == n);
        (
            has("hw"),
            has("phrase"),
            has("password"),
            has("keyfile"),
            !s.recipients.is_empty(),
            s.threshold.is_some(),
        )
    };
    let get = |want: bool, prompt: String, env: &str| -> Result<Option<Zeroizing<String>>> {
        if !want {
            Ok(None)
        } else if optional {
            ask_opt(
                &format!("{prompt}{}", tr!("(Enter to skip) ", "(Enter — пропустить) ")),
                env,
            )
        } else {
            Ok(Some(ask(&prompt, env, false)?))
        }
    };
    let phrase = get(phrase_w, tr!("Secret phrase: ", "Секретная фраза: "), "ZLOCK_PHRASE")?;
    let password = get(pw_w, tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD")?;
    if kf_w && keyfile.is_none() && !optional {
        bail!(tr!("this archive needs --keyfile", "для этого архива нужен --keyfile"));
    }
    let key_password = if key_w {
        if key.is_none() {
            bail!(tr!(
                "this archive is encrypted to keys: pass --key",
                "архив зашифрован на ключи: укажите --key"
            ));
        }
        Some(ask(
            &tr!("Key password: ", "Пароль ключа: "),
            "ZLOCK_KEY_PASSWORD",
            false,
        )?)
    } else {
        None
    };
    let secrets = v4::secrets_from(
        false,
        hw,
        None,
        phrase.as_ref().map(|s| s.as_str()),
        password.as_ref().map(|s| s.as_str()),
        keyfile.as_deref(),
    )?;
    Ok(v4::Creds4 {
        secrets,
        key_path: key,
        key_password,
        verify_from,
        stealth,
    })
}

fn show_signer(s: &Option<v4::Signer>) {
    match s {
        Some(s) if s.pinned => eprintln!(
            "{}",
            tr!(
                "✔ Signature is valid, sender key ID {} matches the expected key",
                "✔ Подпись верна, ключ отправителя ID {} совпал с ожидаемым",
                s.key_id
            )
        ),
        Some(s) => eprintln!(
            "{}",
            tr!(
                "⚠ Signature is valid for key ID {}, but this key is NOT verified (use --verify-from)",
                "⚠ Подпись верна для ключа ID {}, но этот ключ НЕ проверен (используйте --verify-from)",
                s.key_id
            )
        ),
        None => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn pack_v4(
    inputs: Vec<PathBuf>,
    output: PathBuf,
    factors: &FactorArgs,
    keyfile: Option<PathBuf>,
    to: Vec<PathBuf>,
    for_hwid: Option<String>,
    threshold: Option<u8>,
    sign_key: Option<PathBuf>,
    level: i32,
    pad: bool,
    stealth: bool,
    allow_weak: bool,
    force: bool,
) -> Result<PathBuf> {
    let phrase = if factors.phrase {
        Some(ask(&tr!("Secret phrase: ", "Секретная фраза: "), "ZLOCK_PHRASE", true)?)
    } else {
        None
    };
    let password = if factors.password {
        Some(ask(&tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD", true)?)
    } else {
        None
    };
    let secrets = v4::secrets_from(
        true,
        factors.hw || for_hwid.is_some(),
        for_hwid.as_deref(),
        phrase.as_ref().map(|s| s.as_str()),
        password.as_ref().map(|s| s.as_str()),
        keyfile.as_deref(),
    )?;
    let sign = match sign_key {
        Some(p) => Some((
            p,
            ask(
                &tr!("Signing key password: ", "Пароль ключа подписи: "),
                "ZLOCK_SIGN_PASSWORD",
                false,
            )?,
        )),
        None => None,
    };
    v4::pack(v4::PackOpts4 {
        inputs,
        output,
        force,
        secrets,
        recipients: to,
        threshold,
        sign,
        compress: (level > 0).then_some(level),
        pad,
        stealth,
        allow_weak,
        seg_log: v4::DEFAULT_SEG_LOG,
    })
}

fn zmd_open(file: &std::path::Path, key: Option<PathBuf>) -> Result<zmd::Document> {
    let mut c = Credentials::default();
    if let archive::Kind::Zlock(h) = archive::detect(file)? {
        eprintln!("{}", tr!("Required factors: {}", "Требуемые факторы: {}", h.f.to_tag()));
        if h.f.phrase {
            c.phrase = Some(ask(
                &tr!("Secret phrase: ", "Секретная фраза: "),
                "ZLOCK_PHRASE",
                false,
            )?);
        }
        if h.f.password {
            c.password = Some(ask(&tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD", false)?);
        }
        if h.f.pq {
            c.key_password = Some(ask(
                &tr!("Key password: ", "Пароль ключа: "),
                "ZLOCK_KEY_PASSWORD",
                false,
            )?);
            c.key_path = key;
        }
    }
    zmd::load(file, c)
}

fn run_zmd(cmd: ZmdCmd) -> Result<()> {
    match cmd {
        ZmdCmd::New { out, title, force } => {
            let mut d = zmd::Document::new(&title);
            let p = zmd::save(&mut d, &out, None, force)?;
            println!("{}", tr!("Done: {}", "Готово: {}", p.display()));
        }
        ZmdCmd::ZmdPack {
            src,
            out,
            title,
            factors,
            to,
            for_hwid,
            allow_weak,
            force,
        } => {
            let mut d = if src.is_dir() {
                zmd::read_tree(&src)?
            } else {
                let md = std::fs::read_to_string(&src)
                    .with_context(|| tr!("could not read {}", "не удалось прочитать {}", src.display()))?;
                let mut d = zmd::Document::new("");
                d.set_markdown(&md)?;
                d
            };
            if let Some(t) = title {
                d.manifest.insert("title".into(), serde_json::Value::String(t));
            } else if !d.manifest.contains_key("title") {
                if let Some(t) = d.markdown().ok().and_then(|m| zmd::title_from_markdown(&m)) {
                    d.manifest.insert("title".into(), serde_json::Value::String(t));
                }
            }
            let f = Factors {
                hw: factors.hw || for_hwid.is_some(),
                phrase: factors.phrase,
                password: factors.password,
                pq: to.is_some(),
            };
            let prot = zmd::Protection {
                phrase: if f.phrase {
                    Some(ask(&tr!("Secret phrase: ", "Секретная фраза: "), "ZLOCK_PHRASE", true)?)
                } else {
                    None
                },
                password: if f.password {
                    Some(ask(&tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD", true)?)
                } else {
                    None
                },
                factors: f,
                recipient: to,
                for_hwid,
                allow_weak,
            };
            let p = zmd::save(&mut d, &out, Some(prot), force)?;
            println!("{}", tr!("Done: {}", "Готово: {}", p.display()));
        }
        ZmdCmd::ZmdUnpack { file, dest, key } => {
            let d = zmd_open(&file, key)?;
            zmd::write_tree(&d, &dest)?;
            println!("{}", tr!("Extracted to {}", "Распаковано в {}", dest.display()));
        }
        ZmdCmd::ZmdInfo { file, key } => {
            let prot = zmd::is_protected(&file)?;
            let d = zmd_open(&file, key)?;
            println!("{}: {}", tr!("Title", "Заголовок"), d.title());
            println!("{}: {}", tr!("Entry", "Главный файл"), d.entry()?);
            println!(
                "{}: {}",
                tr!("Protected", "Защита"),
                if prot {
                    tr!("yes (ZLOCK)", "да (ZLOCK)")
                } else {
                    tr!("no (plain MDZip)", "нет (обычный MDZip)")
                }
            );
            for f in d.files.keys() {
                println!("  {f}");
            }
        }
        ZmdCmd::ZmdHtml { file, out, key, force } => {
            let d = zmd_open(&file, key)?;
            let out = out.unwrap_or_else(|| file.with_extension("html"));
            if out.exists() && !force {
                bail!(tr!(
                    "{} already exists (use --force)",
                    "{} уже существует (используйте --force)",
                    out.display()
                ));
            }
            std::fs::write(&out, zmd::render_document(&d)?)?;
            println!("{}", tr!("Done: {}", "Готово: {}", out.display()));
        }
    }
    Ok(())
}

fn run() -> Result<()> {
    match parse().cmd {
        Cmd::Pack {
            inputs,
            output,
            format,
            sha256,
            factors,
            to,
            for_hwid,
            keyfile,
            threshold,
            sign: sign_key,
            level,
            pad,
            stealth,
            allow_weak,
            force,
        } => {
            if format.eq_ignore_ascii_case("zlock4") {
                let created = pack_v4(
                    inputs, output, &factors, keyfile, to, for_hwid, threshold, sign_key, level, pad, stealth,
                    allow_weak, force,
                )?;
                if sha256 {
                    formats::write_sidecar(&created)?;
                }
                println!("{}", tr!("Done: {}", "Готово: {}", created.display()));
                return Ok(());
            }
            if keyfile.is_some() || threshold.is_some() || sign_key.is_some() || pad || stealth || to.len() > 1 {
                bail!(tr!(
                    "this option needs --format zlock4",
                    "эта опция работает только с --format zlock4"
                ));
            }
            let to = to.into_iter().next();
            let format = Format::parse(&format)?;
            let f = Factors {
                hw: factors.hw || for_hwid.is_some(),
                phrase: factors.phrase,
                // ZIP и 7z защищаются только паролем — он включается сам
                password: factors.password || matches!(format, Format::Zip | Format::SevenZ),
                pq: to.is_some(),
            };
            let phrase = if f.phrase {
                Some(ask(&tr!("Secret phrase: ", "Секретная фраза: "), "ZLOCK_PHRASE", true)?)
            } else {
                None
            };
            let password = if f.password {
                Some(ask(&tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD", true)?)
            } else {
                None
            };
            let created = archive::pack(PackOpts {
                inputs,
                output,
                factors: f,
                phrase,
                password,
                recipient: to,
                for_hwid,
                allow_weak,
                force,
                format,
                sha256,
            })?;
            let prot = if f.any() { f.to_tag() } else { tr!("none", "нет") };
            println!(
                "{}",
                tr!(
                    "Done: {} (protection: {})",
                    "Готово: {} (защита: {})",
                    created.display(),
                    prot
                )
            );
            if sha256 {
                let side = formats::sidecar_path(&created);
                println!(
                    "{}",
                    tr!("SHA-256 written to {}", "SHA-256 записан в {}", side.display())
                );
            }
            Ok(())
        }
        Cmd::Zmd { cmd } => run_zmd(cmd),
        Cmd::Unpack {
            archive,
            sha256,
            dest,
            key,
            keyfile,
            verify_from,
            only,
            stealth,
            identity,
            factors,
        } => {
            if let Some(expected) = &sha256 {
                // проверка до любых вопросов и разбора архива
                let got = formats::verify_sha256(&archive, Some(expected))?;
                eprintln!("{}", tr!("SHA-256 matches: {}", "SHA-256 совпадает: {}", got));
            }
            if !stealth && age_compat::is_age(&archive).unwrap_or(false) {
                let opener = match identity {
                    Some(f) => age_compat::Opener::Identity(age_compat::parse_identity(
                        &std::fs::read_to_string(&f)
                            .with_context(|| tr!("could not read {}", "не удалось прочитать {}", f.display()))?,
                    )?),
                    None => age_compat::Opener::Passphrase(ask(
                        &tr!("age passphrase: ", "Пароль age: "),
                        "ZLOCK_PASSWORD",
                        false,
                    )?),
                };
                age_compat::unpack(&archive, &dest, &opener)?;
                println!(
                    "{}",
                    tr!(
                        "Decrypted and extracted to {}",
                        "Расшифровано и распаковано в {}",
                        dest.display()
                    )
                );
                return Ok(());
            }
            if stealth || matches!(archive::detect(&archive), Ok(archive::Kind::V4)) {
                let c = v4_creds(&archive, key, keyfile, verify_from, stealth, &factors)?;
                let mut a = v4::Archive4::open(&archive, &c)?;
                show_signer(&a.signer);
                let n = a.extract(&dest, &only)?;
                println!(
                    "{}",
                    tr!(
                        "Verified and extracted {} file(s) to {}",
                        "Проверено и распаковано файлов: {} в {}",
                        n,
                        dest.display()
                    )
                );
                return Ok(());
            }
            let (phrase, password, key_password) = match archive::detect(&archive)? {
                archive::Kind::V4 => unreachable!("handled above"),
                archive::Kind::Foreign { format, encrypted } => {
                    eprintln!(
                        "{}",
                        tr!(
                            "{} archive (not created by zlock)",
                            "Архив {} (создан не zlock)",
                            format.label()
                        )
                    );
                    let password = if encrypted {
                        Some(ask(&tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD", false)?)
                    } else {
                        None
                    };
                    (None, password, None)
                }
                archive::Kind::Zlock(h) => {
                    eprintln!("{}", tr!("Required factors: {}", "Требуемые факторы: {}", h.f.to_tag()));
                    let phrase = if h.f.phrase {
                        Some(ask(
                            &tr!("Secret phrase: ", "Секретная фраза: "),
                            "ZLOCK_PHRASE",
                            false,
                        )?)
                    } else {
                        None
                    };
                    let password = if h.f.password {
                        Some(ask(&tr!("Password: ", "Пароль: "), "ZLOCK_PASSWORD", false)?)
                    } else {
                        None
                    };
                    let key_password = if h.f.pq {
                        Some(ask(
                            &tr!("Key password: ", "Пароль ключа: "),
                            "ZLOCK_KEY_PASSWORD",
                            false,
                        )?)
                    } else {
                        None
                    };
                    (phrase, password, key_password)
                }
                archive::Kind::Plain { encrypted } => {
                    eprintln!(
                        "{}",
                        tr!(
                            "Standard ZIP (not created by zlock): integrity is checked by CRC only",
                            "Обычный ZIP (не создан zlock): целостность проверяется только по CRC"
                        )
                    );
                    let password = if encrypted {
                        Some(ask(&tr!("ZIP password: ", "Пароль ZIP: "), "ZLOCK_PASSWORD", false)?)
                    } else {
                        None
                    };
                    (None, password, None)
                }
            };
            archive::unpack_with_credentials(
                &archive,
                &dest,
                Credentials {
                    phrase,
                    password,
                    key_path: key,
                    key_password,
                    // хеш уже сверён выше: повторно хешировать большой архив не нужно
                    sha256: None,
                },
            )?;
            println!(
                "{}",
                tr!(
                    "Verified and extracted to {}",
                    "Проверено и распаковано в {}",
                    dest.display()
                )
            );
            Ok(())
        }
        Cmd::List {
            archive,
            key,
            keyfile,
            verify_from,
            stealth,
            factors,
        } => {
            let c = v4_creds(&archive, key, keyfile, verify_from, stealth, &factors)?;
            let (names, signer) = v4::list(&archive, &c)?;
            show_signer(&signer);
            for (n, size) in &names {
                println!("{size:>12}  {n}");
            }
            println!("{}", tr!("{} file(s)", "файлов: {}", names.len()));
            Ok(())
        }
        Cmd::Protect {
            archive,
            percent,
            force,
        } => {
            let p = parity::protect(&archive, percent, None, force)?;
            println!(
                "{}",
                tr!(
                    "Parity file written: {} (keep it separate from the archive's disk if you can)",
                    "Файл чётности записан: {} (по возможности храните его на другом носителе)",
                    p.display()
                )
            );
            Ok(())
        }
        Cmd::Repair { archive, par, check } => {
            let par = par.unwrap_or_else(|| {
                let mut s = archive.clone().into_os_string();
                s.push(".par");
                PathBuf::from(s)
            });
            let r = if check {
                parity::verify(&archive, &par)?
            } else {
                parity::repair(&archive, &par)?
            };
            println!(
                "{}",
                tr!(
                    "Blocks: {}, damaged: {}, repaired: {}, recoverable: {}",
                    "Блоков: {}, повреждено: {}, исправлено: {}, можно восстановить: {}",
                    r.total_shards,
                    r.damaged_shards,
                    r.repaired,
                    r.recoverable
                )
            );
            if r.damaged_shards > 0 && !r.recoverable {
                bail!(tr!(
                    "too much damage to repair",
                    "повреждений слишком много для восстановления"
                ));
            }
            Ok(())
        }
        Cmd::PaperkeyExport { key, qr } => {
            let data = std::fs::read(&key)?;
            let label = key
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            println!("{}", paperkey::encode(&data, &label)?);
            if qr {
                println!("{}", paperkey::qr_text(&data)?);
            }
            eprintln!(
                "{}",
                tr!(
                    "The key stays protected by its own password; print this on paper and store it safely.",
                    "Ключ остаётся защищён своим паролем; распечатайте и храните в надёжном месте."
                )
            );
            Ok(())
        }
        Cmd::PaperkeyImport { text, out, force } => {
            let data = paperkey::decode(&std::fs::read_to_string(&text)?)?;
            pq::write_file(&out, &data, true, force)?;
            println!("{}", tr!("Key restored: {}", "Ключ восстановлен: {}", out.display()));
            Ok(())
        }
        Cmd::Sha256 { file } => {
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            println!("{}  {name}", formats::sha256_file(&file)?);
            Ok(())
        }
        Cmd::Info { archive } => {
            let i = archive::describe(&archive)?;
            println!("{}", tr!("Format:   {}", "Формат:   {}", i.format));
            if i.generic {
                let enc = if i.factors.is_empty() {
                    tr!("no", "нет")
                } else {
                    tr!("yes (password)", "да (пароль)")
                };
                println!("{}", tr!("Encrypted: {}", "Шифрование: {}", enc));
            } else {
                println!("{}", tr!("Factors:  {}", "Факторы:  {}", i.factors));
                println!("{}", i.kdf);
            }
            if let Some(id) = &i.pq_id {
                println!(
                    "{}",
                    tr!(
                        "PQ key:   ML-KEM-768 + X25519, ID {id}",
                        "PQ-ключ:  ML-KEM-768 + X25519, ID {id}"
                    )
                );
            }
            if i.hidden {
                println!(
                    "{}",
                    tr!(
                        "Entries:  hidden (names, sizes and file count are encrypted)",
                        "Записи:   скрыты (имена, размеры и число файлов зашифрованы)"
                    )
                );
            } else {
                println!("{}", tr!("Entries:  {}", "Записей:  {}", i.entries.len()));
                for n in &i.entries {
                    println!("  {n}");
                }
            }
            Ok(())
        }
        Cmd::Hwid => {
            println!("{}", hwid::hwid()?);
            Ok(())
        }
        Cmd::AgeKeygen { out, force } => {
            if out.exists() && !force {
                bail!(tr!(
                    "{} already exists (use --force)",
                    "{} уже существует (используйте --force)",
                    out.display()
                ));
            }
            let (sk, pk) = age_compat::keygen();
            let text = format!("# public key: {pk}\n{}\n", *sk);
            pq::write_file(&out, text.as_bytes(), true, force)?;
            println!("{}", tr!("Public key: {}", "Публичный ключ: {}", pk));
            println!(
                "{}",
                tr!(
                    "Secret key saved to {} (keep private!)",
                    "Секретный ключ сохранён в {} (храните в тайне!)",
                    out.display()
                )
            );
            Ok(())
        }
        Cmd::AgePack {
            inputs,
            out,
            to,
            passphrase,
            force,
        } => {
            let target = if passphrase {
                if !to.is_empty() {
                    bail!(tr!(
                        "use either --passphrase or --to",
                        "используйте либо --passphrase, либо --to"
                    ));
                }
                let p = ask(&tr!("age passphrase: ", "Пароль age: "), "ZLOCK_PASSWORD", true)?;
                age_compat::Target::Passphrase(p, age_compat::DEFAULT_LOG_N)
            } else {
                if to.is_empty() {
                    bail!(tr!(
                        "specify --to <age1…> or --passphrase",
                        "укажите --to <age1…> или --passphrase"
                    ));
                }
                let mut keys = Vec::new();
                for t in &to {
                    let text = if std::path::Path::new(t).is_file() {
                        std::fs::read_to_string(t)?
                    } else {
                        t.clone()
                    };
                    let line = text
                        .lines()
                        .map(|l| l.trim().trim_start_matches("# public key:").trim())
                        .find(|l| l.starts_with("age1"))
                        .unwrap_or(text.trim());
                    keys.push(age_compat::parse_recipient(line)?);
                }
                age_compat::Target::Keys(keys)
            };
            let o = age_compat::pack(&inputs, &out, &target, force)?;
            println!("{}", tr!("Created {}", "Создан {}", o.display()));
            Ok(())
        }
        Cmd::Keygen {
            out,
            force,
            sign: signing,
        } => {
            if signing {
                let pw = ask(
                    &tr!("Password for the signing key: ", "Пароль для ключа подписи: "),
                    "ZLOCK_SIGN_PASSWORD",
                    true,
                )?;
                let (p, k, id) = sign::keygen_files(&out, &pw, force)?;
                println!(
                    "{}",
                    tr!(
                        "Signing public key: {} (share it)",
                        "Публичный ключ подписи: {} (передайте)",
                        p.display()
                    )
                );
                println!(
                    "{}",
                    tr!(
                        "Signing secret key: {} (keep private!)",
                        "Секретный ключ подписи: {} (храните в тайне!)",
                        k.display()
                    )
                );
                println!("{}", tr!("Key ID:      {id}", "ID ключа:        {id}"));
                return Ok(());
            }
            let pw = ask(
                &tr!("Password for the secret key: ", "Пароль для секретного ключа: "),
                "ZLOCK_KEY_PASSWORD",
                true,
            )?;
            let (p, k, id) = pq::keygen_files(&out, &pw, force)?;
            println!(
                "{}",
                tr!(
                    "Public key:  {} (safe to share)",
                    "Публичный ключ:  {} (можно передавать)",
                    p.display()
                )
            );
            println!(
                "{}",
                tr!(
                    "Secret key:  {} (keep private!)",
                    "Секретный ключ:  {} (храните в тайне!)",
                    k.display()
                )
            );
            println!("{}", tr!("Key ID:      {id}", "ID ключа:        {id}"));
            Ok(())
        }
    }
}

fn main() {
    i18n::set_language(&std::env::var("ZLOCK_LANG").unwrap_or_default());
    if let Err(e) = run() {
        eprintln!("{}", tr!("Error: {e:#}", "Ошибка: {e:#}"));
        eprintln!("zlock · {WATERMARK}");
        std::process::exit(1);
    }
}
