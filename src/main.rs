// zlock — терминальный интерфейс (CLI)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT

use anyhow::{bail, Result};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use zeroize::Zeroizing;
use zlock_core::archive::{self, Credentials, PackOpts};
use zlock_core::kdf::Factors;
use zlock_core::{hwid, pq, WATERMARK};

#[derive(Parser)]
#[command(
    name = "zlock",
    version,
    author = "PsyGioX — GitHub.com/PsyGioX",
    about = "ZIP (AES-256) с защитой по железу, фразе, паролю и постквантовым ключом ML-KEM-768 + X25519",
    after_help = "GitHub.com/PsyGioX"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Создать защищённый архив
    Pack {
        /// Файлы и папки для упаковки
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Путь к создаваемому архиву
        #[arg(short, long)]
        output: PathBuf,
        #[command(flatten)]
        factors: FactorArgs,
        /// Зашифровать на постквантовый публичный ключ получателя (.pub)
        #[arg(long, value_name = "FILE.pub")]
        to: Option<PathBuf>,
        /// Привязать к другой машине (значение `zlock hwid`, полученное на ней)
        #[arg(long, value_name = "HWID")]
        for_hwid: Option<String>,
        /// Разрешить слабую защиту только по железу
        #[arg(long)]
        allow_weak: bool,
        /// Перезаписать существующий архив
        #[arg(long)]
        force: bool,
    },
    /// Проверить целостность и распаковать архив
    Unpack {
        archive: PathBuf,
        /// Папка назначения
        #[arg(short, long, default_value = ".")]
        dest: PathBuf,
        /// Секретный постквантовый ключ (.key), если архив зашифрован на ключ
        #[arg(long, value_name = "FILE.key")]
        key: Option<PathBuf>,
    },
    /// Показать параметры защиты и список записей
    Info { archive: PathBuf },
    /// Показать HWID этой машины
    Hwid,
    /// Создать постквантовую пару ключей (PREFIX.pub и PREFIX.key)
    Keygen {
        /// Префикс имени файлов ключа (без расширения)
        #[arg(short, long)]
        out: PathBuf,
        /// Перезаписать существующие файлы
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args)]
struct FactorArgs {
    /// Привязка к железу этой машины
    #[arg(long)]
    hw: bool,
    /// Защита секретной фразой
    #[arg(long)]
    phrase: bool,
    /// Защита паролем
    #[arg(long)]
    password: bool,
}

/// Значение берётся из переменной окружения (для скриптов) или скрытым вводом.
fn ask(prompt: &str, env: &str, confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var(env) {
        eprintln!("⚠ {env} взят из окружения (виден процессам этого пользователя)");
        return Ok(Zeroizing::new(v));
    }
    let a = Zeroizing::new(rpassword::prompt_password(prompt)?);
    if a.is_empty() {
        bail!("пустое значение недопустимо");
    }
    if confirm && *Zeroizing::new(rpassword::prompt_password("Повторите: ")?) != *a {
        bail!("значения не совпадают");
    }
    Ok(a)
}

fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Pack {
            inputs,
            output,
            factors,
            to,
            for_hwid,
            allow_weak,
            force,
        } => {
            let f = Factors {
                hw: factors.hw || for_hwid.is_some(),
                phrase: factors.phrase,
                password: factors.password,
                pq: to.is_some(),
            };
            let phrase = if f.phrase {
                Some(ask("Секретная фраза: ", "ZLOCK_PHRASE", true)?)
            } else {
                None
            };
            let password = if f.password {
                Some(ask("Пароль: ", "ZLOCK_PASSWORD", true)?)
            } else {
                None
            };
            archive::pack(PackOpts {
                inputs,
                output: output.clone(),
                factors: f,
                phrase,
                password,
                recipient: to,
                for_hwid,
                allow_weak,
                force,
            })?;
            println!("Готово: {} (факторы: {})", output.display(), f.to_tag());
            Ok(())
        }
        Cmd::Unpack { archive, dest, key } => {
            let h = archive::read_header(&archive)?;
            eprintln!("Требуемые факторы: {}", h.f.to_tag());
            let phrase = if h.f.phrase {
                Some(ask("Секретная фраза: ", "ZLOCK_PHRASE", false)?)
            } else {
                None
            };
            let password = if h.f.password {
                Some(ask("Пароль: ", "ZLOCK_PASSWORD", false)?)
            } else {
                None
            };
            let key_password = if h.f.pq {
                Some(ask("Пароль ключа: ", "ZLOCK_KEY_PASSWORD", false)?)
            } else {
                None
            };
            archive::unpack_with_credentials(
                &archive,
                &dest,
                Credentials {
                    phrase,
                    password,
                    key_path: key,
                    key_password,
                },
            )?;
            println!("Проверено и распаковано в {}", dest.display());
            Ok(())
        }
        Cmd::Info { archive } => {
            let i = archive::describe(&archive)?;
            println!("Формат:   {}", i.format);
            println!("Факторы:  {}", i.factors);
            println!("{}", i.kdf);
            if let Some(id) = &i.pq_id {
                println!("PQ-ключ:  ML-KEM-768 + X25519, ID {id}");
            }
            println!("Записей:  {} (имена в ZIP не шифруются)", i.entries.len());
            for n in &i.entries {
                println!("  {n}");
            }
            Ok(())
        }
        Cmd::Hwid => {
            println!("{}", hwid::hwid()?);
            Ok(())
        }
        Cmd::Keygen { out, force } => {
            let pw = ask("Пароль для секретного ключа: ", "ZLOCK_KEY_PASSWORD", true)?;
            let (p, k, id) = pq::keygen_files(&out, &pw, force)?;
            println!("Публичный ключ:  {} (можно передавать)", p.display());
            println!("Секретный ключ:  {} (храните в тайне!)", k.display());
            println!("ID ключа:        {id}");
            Ok(())
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Ошибка: {e:#}");
        eprintln!("zlock · {WATERMARK}");
        std::process::exit(1);
    }
}
