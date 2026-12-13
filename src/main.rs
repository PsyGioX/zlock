// zlock — терминальный интерфейс (CLI)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT

use anyhow::{bail, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::path::PathBuf;
use zeroize::Zeroizing;
use zlock_core::archive::{self, Credentials, PackOpts};
use zlock_core::formats::{self, Format};
use zlock_core::kdf::Factors;
use zlock_core::tr;
use zlock_core::{hwid, i18n, pq, WATERMARK};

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
        /// Archive format: zlock (all factors, hidden names), zip or 7z (password only), tar.gz (no encryption)
        #[arg(short, long, default_value = "zlock", value_name = "FORMAT")]
        format: String,
        /// Also write ARCHIVE.sha256 with the archive's SHA-256 checksum
        #[arg(long)]
        sha256: bool,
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
    },
    /// Show protection settings and entries
    Info { archive: PathBuf },
    /// Print the SHA-256 checksum of a file (for example, an archive)
    Sha256 { file: PathBuf },
    /// Show the HWID of this machine
    Hwid,
    /// Create a post-quantum key pair (PREFIX.pub and PREFIX.key)
    Keygen {
        /// Key file name prefix (no extension)
        #[arg(short, long)]
        out: PathBuf,
        /// Overwrite existing files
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
            allow_weak,
            force,
        } => {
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
        Cmd::Unpack {
            archive,
            sha256,
            dest,
            key,
        } => {
            if let Some(expected) = &sha256 {
                // проверка до любых вопросов и разбора архива
                let got = formats::verify_sha256(&archive, Some(expected))?;
                eprintln!("{}", tr!("SHA-256 matches: {}", "SHA-256 совпадает: {}", got));
            }
            let (phrase, password, key_password) = match archive::detect(&archive)? {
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
        Cmd::Keygen { out, force } => {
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
