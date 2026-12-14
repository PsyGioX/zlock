// zlock — бумажная копия секрета (paper key): текст Crockford base32 с контролем по строкам и QR-код
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Формат текста (ZLOCK-PAPERKEY-1):
//
//   ZLOCK-PAPERKEY-1 <метка> <длина в байтах> <первые 4 байта SHA-256, hex>
//   01 XXXXX XXXXX XXXXX XXXXX XXXXX - CCCC
//   02 ...
//   END <первые 8 байт SHA-256, hex>
//
// Данные кодируются алфавитом Crockford (без I, L, O, U). В строке 25 символов (5 групп по 5); `CCCC` — CRC-16/CCITT
// номера строки и её символов, записанный четырьмя символами base32. Ошибка при переписывании находится с точностью до строки.
// Пустые данные не поддерживаются, максимум — 1024 байта (ключи zlock занимают около 150 байт).

use crate::tr;
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};

/// Максимальный размер данных, байт.
pub const MAX_LEN: usize = 1024;
const TAG: &str = "ZLOCK-PAPERKEY-1";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const GROUP: usize = 5;
const GROUPS_PER_LINE: usize = 5;
const LINE_CHARS: usize = GROUP * GROUPS_PER_LINE;

/// CRC-16/CCITT-FALSE.
fn crc16(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in bytes {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Контрольная группа строки: CRC-16 от номера строки (1 байт) и её символов.
fn line_check(no: usize, chars: &[u8]) -> [u8; 4] {
    let mut v = vec![no as u8];
    v.extend_from_slice(chars);
    let c = u32::from(crc16(&v));
    let mut out = [0u8; 4];
    for (i, o) in out.iter_mut().enumerate() {
        *o = ALPHABET[((c >> (5 * (3 - i as u32))) & 31) as usize];
    }
    out
}

fn b32_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize]);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize]);
    }
    out
}

/// Значение символа Crockford (регистр не важен; O→0, I и L→1).
fn val(c: u8) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        c => c,
    };
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u8)
}

/// Нормализует токен: верхний регистр и алиасы; `None`, если есть недопустимый символ.
fn normalize(tok: &str) -> Option<Vec<u8>> {
    tok.bytes().map(|c| val(c).map(|v| ALPHABET[usize::from(v)])).collect()
}

fn b32_decode(chars: &[u8], byte_len: usize) -> Result<Vec<u8>> {
    if chars.len() != (byte_len * 8).div_ceil(5) {
        bail!(tr!(
            "the paper key is truncated or has extra characters",
            "бумажный ключ обрезан или содержит лишние символы"
        ));
    }
    let mut out = Vec::with_capacity(byte_len);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in chars {
        let v = val(c).ok_or_else(|| anyhow!("base32"))?;
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    // оставшиеся биты дополнения должны быть нулевыми
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        bail!(tr!("the paper key is corrupted", "бумажный ключ повреждён"));
    }
    Ok(out)
}

/// Печатаемая копия секрета. `label` — подпись для людей (пробелы заменяются на `_`).
pub fn encode(data: &[u8], label: &str) -> Result<String> {
    if data.is_empty() {
        bail!(tr!("there is nothing to encode", "нечего кодировать"));
    }
    if data.len() > MAX_LEN {
        bail!(tr!(
            "too much data for a paper key (max {MAX_LEN} bytes)",
            "слишком много данных для бумажного ключа (максимум {MAX_LEN} байт)"
        ));
    }
    let label: String = label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let label = if label.is_empty() { "-".to_string() } else { label };
    let sha = Sha256::digest(data);
    let mut out = format!("{TAG} {label} {} {}\n", data.len(), hex::encode(&sha[..4]));
    for (i, line) in b32_encode(data).chunks(LINE_CHARS).enumerate() {
        let no = i + 1;
        out.push_str(&format!("{no:02}"));
        for g in line.chunks(GROUP) {
            out.push(' ');
            out.push_str(std::str::from_utf8(g)?);
        }
        out.push_str(" - ");
        out.push_str(std::str::from_utf8(&line_check(no, line))?);
        out.push('\n');
    }
    out.push_str(&format!("END {}\n", hex::encode(&sha[..8])));
    Ok(out)
}

/// Разбирает текст, созданный `encode`. Регистр, пробелы, пустые строки и посторонний текст вокруг блока не важны.
/// При ошибке в строке данных сообщает её номер (по бумажной нумерации, с 1).
pub fn decode(text: &str) -> Result<Vec<u8>> {
    let mut lines = text.lines().map(str::trim);
    let header = lines
        .find(|l| l.to_ascii_uppercase().starts_with(TAG))
        .ok_or_else(|| anyhow!(tr!("no paper key header found", "заголовок бумажного ключа не найден")))?;
    let toks: Vec<&str> = header.split_whitespace().collect();
    if toks.len() < 4 {
        bail!(tr!(
            "the paper key header is malformed",
            "заголовок бумажного ключа повреждён"
        ));
    }
    let len: usize = toks[toks.len() - 2].parse().map_err(|_| {
        anyhow!(tr!(
            "the paper key header is malformed",
            "заголовок бумажного ключа повреждён"
        ))
    })?;
    if len == 0 || len > MAX_LEN {
        bail!(tr!(
            "invalid length in the paper key header",
            "неверная длина в заголовке бумажного ключа"
        ));
    }
    let want4 = hex::decode(toks[toks.len() - 1])
        .ok()
        .filter(|v| v.len() == 4)
        .ok_or_else(|| {
            anyhow!(tr!(
                "the paper key header is malformed",
                "заголовок бумажного ключа повреждён"
            ))
        })?;

    let total = (len * 8).div_ceil(5);
    let mut chars: Vec<u8> = Vec::with_capacity(total);
    let mut no = 0usize;
    let mut end: Option<Vec<u8>> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks[0].eq_ignore_ascii_case("END") {
            end = toks.get(1).and_then(|h| hex::decode(h).ok()).filter(|v| v.len() == 8);
            if end.is_none() {
                bail!(tr!("the END line is malformed", "строка END повреждена"));
            }
            break;
        }
        no += 1;
        let bad = || {
            anyhow!(tr!(
                "line {no}: typo or damaged line",
                "строка {no}: опечатка или повреждённая строка"
            ))
        };
        // номер строки, группы данных, необязательный «-», контрольная группа
        let toks: Vec<&str> = toks.into_iter().filter(|t| *t != "-").collect();
        if toks.len() < 3 {
            return Err(bad());
        }
        let n = normalize(toks[0]).ok_or_else(bad)?;
        if n != format!("{no:02}").as_bytes() {
            return Err(bad());
        }
        let mut data = Vec::new();
        for t in &toks[1..toks.len() - 1] {
            data.extend(normalize(t).ok_or_else(bad)?);
        }
        let check = normalize(toks[toks.len() - 1]).ok_or_else(bad)?;
        if data.is_empty() || data.len() > LINE_CHARS || check != line_check(no, &data) {
            return Err(bad());
        }
        // короткой может быть только последняя строка; полнота проверяется по длине ниже
        chars.extend(data);
        if chars.len() > total {
            bail!(tr!("line {no}: extra data", "строка {no}: лишние данные"));
        }
    }
    let Some(end) = end else {
        bail!(tr!(
            "the paper key is truncated (no END line)",
            "бумажный ключ обрезан (нет строки END)"
        ));
    };
    let data = b32_decode(&chars, len)?;
    let sha = Sha256::digest(&data);
    if sha[..4] != want4[..] || sha[..8] != end[..] {
        bail!(tr!(
            "the SHA-256 check failed: the paper key is damaged",
            "проверка SHA-256 не пройдена: бумажный ключ повреждён"
        ));
    }
    Ok(data)
}

/// QR-код сырых байт в виде компактного текста из полублоков (█ ▀ ▄), тихая зона 4 модуля.
/// Символ означает тёмный модуль (чёрные чернила на белой бумаге); на тёмном терминале изображение инвертировано.
pub fn qr_text(data: &[u8]) -> Result<String> {
    if data.is_empty() || data.len() > MAX_LEN {
        bail!(tr!(
            "invalid data size for a QR code (1..={MAX_LEN} bytes)",
            "недопустимый размер данных для QR-кода (1..={MAX_LEN} байт)"
        ));
    }
    let qr = qrcode::QrCode::with_error_correction_level(data, qrcode::EcLevel::L)
        .map_err(|e| anyhow!(tr!("QR code: {e}", "QR-код: {e}")))?;
    const Q: usize = 4;
    let w = qr.width();
    let colors = qr.to_colors();
    let size = w + 2 * Q;
    let dark = |x: usize, y: usize| -> bool {
        x >= Q && y >= Q && x < w + Q && y < w + Q && colors[(y - Q) * w + (x - Q)] == qrcode::Color::Dark
    };
    let mut out = String::new();
    for y in (0..size).step_by(2) {
        for x in 0..size {
            out.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 37 + 11) as u8).collect()
    }

    #[test]
    fn roundtrip_all_lengths() {
        assert!(encode(&[], "x").is_err()); // пустые данные не поддерживаются
        for n in 1..=200 {
            let d = sample(n);
            let t = encode(&d, "my key").unwrap();
            assert_eq!(decode(&t).unwrap(), d, "len {n}");
        }
        let big = sample(MAX_LEN);
        assert_eq!(decode(&encode(&big, "b").unwrap()).unwrap(), big);
        assert!(encode(&sample(MAX_LEN + 1), "b").is_err());
    }

    #[test]
    fn typo_is_located_to_a_line() {
        let d = sample(100); // 160 символов → 7 строк
        let t = encode(&d, "k").unwrap();
        let mut lines: Vec<String> = t.lines().map(String::from).collect();
        // заменяем один символ в данных строки 3 (индекс 3: заголовок, 01, 02, 03)
        let l = &mut lines[3];
        let pos = l.find(' ').unwrap() + 1;
        let c = l.as_bytes()[pos];
        let repl = if c == b'A' { 'B' } else { 'A' };
        l.replace_range(pos..pos + 1, &repl.to_string());
        let e = decode(&lines.join("\n")).unwrap_err().to_string();
        assert!(e.contains('3'), "{e}");
    }

    #[test]
    fn lowercase_aliases_and_noise_are_accepted() {
        let d = sample(60);
        let t = encode(&d, "k").unwrap();
        // нижний регистр, лишние пробелы, пустые строки и посторонний текст
        let mut mangled = String::from("Dear me, print this:\n\n");
        for l in t.lines() {
            mangled.push_str(&format!("   {}  \n\n", l.to_lowercase().replace(' ', "   ")));
        }
        mangled.push_str("-- end of letter --\n");
        assert_eq!(decode(&mangled).unwrap(), d);
        // алиасы: 0→o, 1→l/i в строках данных (кроме заголовка и END)
        let aliased: String = t
            .lines()
            .enumerate()
            .map(|(i, l)| {
                if i == 0 || l.starts_with("END") {
                    l.to_string()
                } else {
                    l.replace('0', "O").replace('1', "l")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(decode(&aliased).unwrap(), d);
    }

    #[test]
    fn truncation_is_rejected() {
        let d = sample(100);
        let t = encode(&d, "k").unwrap();
        let lines: Vec<&str> = t.lines().collect();
        // нет END
        assert!(decode(&lines[..lines.len() - 1].join("\n")).is_err());
        // нет последней строки данных, но END на месте
        let mut cut: Vec<&str> = lines[..lines.len() - 2].to_vec();
        cut.push(lines[lines.len() - 1]);
        assert!(decode(&cut.join("\n")).is_err());
        // нет строки из середины
        let mut gap = lines.clone();
        gap.remove(2);
        assert!(decode(&gap.join("\n")).is_err());
        assert!(decode("hello").is_err());
    }

    #[test]
    fn label_does_not_matter() {
        let d = sample(40);
        let t = encode(&d, "alice  secret\tkey").unwrap();
        assert!(t.lines().next().unwrap().contains("alice_secret_key"));
        let relabeled = t.replacen("alice_secret_key", "ДРУГАЯ метка", 1);
        assert_eq!(decode(&relabeled).unwrap(), d);
        assert!(encode(&d, "").unwrap().lines().next().unwrap().contains(" - "));
    }

    #[test]
    fn modified_header_hash_is_rejected() {
        let d = sample(40);
        let t = encode(&d, "k").unwrap();
        let sha = hex::encode(&Sha256::digest(&d)[..4]);
        assert!(decode(&t.replacen(&sha, "00000000", 1)).is_err());
    }

    #[test]
    fn qr_has_expected_shape() {
        let q = qr_text(&sample(150)).unwrap();
        assert!(!q.is_empty());
        let rows: Vec<&str> = q.lines().collect();
        let width = rows[0].chars().count();
        assert!(rows.iter().all(|r| r.chars().count() == width));
        // полублоки: высота в строках ≈ половина ширины в символах
        assert!((rows.len() * 2).abs_diff(width) <= 1, "{} x {}", rows.len(), width);
        assert!(qr_text(&[]).is_err());
        assert!(qr_text(&sample(MAX_LEN + 1)).is_err());
    }
}
