// zlock-core — ядро: ZIP AES-256 + Argon2id + гибридный PQ-KEM (ML-KEM-768 + X25519)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Используется терминальной утилитой `zlock` и графическим интерфейсом WinUI 3
// (через C-интерфейс в модуле `ffi`, библиотека zlock_core.dll / libzlock_core.so).

#![deny(unsafe_code)] // unsafe разрешён только в ffi.rs

// unrar (C++) на Windows использует CryptGenRandom и др. из advapi32; раньше библиотеку подтягивала
// старая getrandom, а getrandom 0.4 её больше не линкует — указываем явно.
#[cfg(all(windows, feature = "rar"))]
#[link(name = "advapi32")]
#[allow(unsafe_code)]
unsafe extern "C" {}

pub mod age_compat;
pub mod archive;
pub mod ffi;
pub mod formats;
pub mod hwid;
pub mod i18n;
pub mod kdf;
mod osrng;
pub mod paperkey;
pub mod parity;
pub mod pq;
pub mod shamir;
pub mod sign;
pub mod v4;
pub mod zmd;

/// Водяной знак проекта: встроен в бинарники и в вывод ключа.
pub const WATERMARK: &str = "GitHub.com/PsyGioX";
