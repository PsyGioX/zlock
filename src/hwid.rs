// zlock — аппаратный идентификатор машины
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// ВАЖНО: HWID — это привязка, а не секрет. machine-id и MachineGuid
// читаются любым локальным пользователем, поэтому одиночный фактор --hw
// по умолчанию запрещён (см. docs/SECURITY_AUDIT.md, ZL-02).

use crate::tr;
#[cfg(not(windows))]
use anyhow::bail;
use anyhow::Result;
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
fn raw_machine_id() -> Result<String> {
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let s = s.trim();
            if !s.is_empty() {
                return Ok(s.to_lowercase());
            }
        }
    }
    bail!(tr!(
        "could not read /etc/machine-id",
        "не удалось прочитать /etc/machine-id"
    ))
}

#[cfg(windows)]
fn raw_machine_id() -> Result<String> {
    use anyhow::Context;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ | KEY_WOW64_64KEY)
        .context(tr!(
            "no access to HKLM\\SOFTWARE\\Microsoft\\Cryptography",
            "нет доступа к HKLM\\SOFTWARE\\Microsoft\\Cryptography"
        ))?;
    let guid: String = key
        .get_value("MachineGuid")
        .context(tr!("MachineGuid not found", "не найден MachineGuid"))?;
    Ok(guid.trim().to_lowercase())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn raw_machine_id() -> Result<String> {
    bail!(tr!(
        "hardware binding is supported only on Linux and Windows",
        "привязка к железу поддерживается только в Linux и Windows"
    ))
}

/// SHA-256 от сырого ID с доменной меткой: сам GUID/machine-id наружу не показывается.
pub fn hwid() -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"zlock-hwid:");
    h.update(raw_machine_id()?.as_bytes());
    Ok(hex::encode(h.finalize()))
}
