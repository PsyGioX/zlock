// zlock — разделение секрета по Шамиру над GF(2^8) (порог k из n)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Секрет делится побайтно: для каждого байта выбирается случайный многочлен степени k-1 со свободным членом = байт секрета,
// доля с номером x — значение многочлена в точке x. Любые k долей восстанавливают секрет (интерполяция Лагранжа в нуле),
// k-1 долей не дают о нём никакой информации. Умножение в поле — без таблиц и ветвлений по данным.

use crate::tr;
use anyhow::{bail, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

/// Умножение в GF(2^8) по неприводимому многочлену x^8+x^4+x^3+x+1 (0x11B), без ветвлений по данным.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let hi = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(hi));
        b >>= 1;
    }
    p
}

/// Обратный элемент: a^254 (для a ≠ 0).
fn inv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    while e > 0 {
        if e & 1 == 1 {
            r = mul(r, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    r
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// Номер доли (1..=255), он же точка вычисления многочлена.
    pub x: u8,
    pub y: Vec<u8>,
}

/// Делит `secret` на `n` долей с порогом `k` (2 ≤ k ≤ n ≤ 255).
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<Share>> {
    if secret.is_empty() || k < 2 || k > n {
        bail!(tr!(
            "invalid threshold: need 2 <= k <= n",
            "неверный порог: нужно 2 <= k <= n"
        ));
    }
    let mut shares: Vec<Share> = (1..=n)
        .map(|x| Share {
            x,
            y: vec![0u8; secret.len()],
        })
        .collect();
    let mut coef = Zeroizing::new(vec![0u8; k as usize]);
    for (i, &s) in secret.iter().enumerate() {
        OsRng.fill_bytes(&mut coef[..]);
        coef[0] = s;
        for sh in shares.iter_mut() {
            // схема Горнера
            let mut acc = 0u8;
            for &c in coef.iter().rev() {
                acc = mul(acc, sh.x) ^ c;
            }
            sh.y[i] = acc;
        }
    }
    Ok(shares)
}

/// Восстанавливает секрет по долям (их должно быть не меньше порога; лишние безвредны).
pub fn combine(shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
    if shares.len() < 2 {
        bail!(tr!("not enough shares", "недостаточно долей"));
    }
    let len = shares[0].y.len();
    for (i, s) in shares.iter().enumerate() {
        if s.x == 0 || s.y.len() != len || shares[..i].iter().any(|o| o.x == s.x) {
            bail!(tr!("invalid or duplicated shares", "неверные или повторяющиеся доли"));
        }
    }
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (i, si) in shares.iter().enumerate() {
        // коэффициент Лагранжа в нуле: ∏ xj / (xj ^ xi)
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i != j {
                num = mul(num, sj.x);
                den = mul(den, sj.x ^ si.x);
            }
        }
        let l = mul(num, inv(den));
        for (o, &y) in out.iter_mut().zip(&si.y) {
            *o ^= mul(l, y);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_arithmetic() {
        // известное значение для AES-поля: 0x57 * 0x83 = 0xC1
        assert_eq!(mul(0x57, 0x83), 0xc1);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a={a}");
        }
    }

    #[test]
    fn any_k_of_n_recover_and_fewer_do_not() {
        let secret: Vec<u8> = (0..32).map(|i| (i * 7 + 3) as u8).collect();
        let sh = split(&secret, 3, 5).unwrap();
        let subsets: [&[usize]; 4] = [&[0, 1, 2], &[4, 2, 0], &[1, 3, 4], &[0, 1, 2, 3, 4]];
        for idx in subsets {
            let pick: Vec<Share> = idx.iter().map(|&i| sh[i].clone()).collect();
            assert_eq!(*combine(&pick).unwrap(), secret);
        }
        let two: Vec<Share> = vec![sh[0].clone(), sh[1].clone()];
        assert_ne!(*combine(&two).unwrap(), secret);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(split(&[1, 2, 3], 1, 3).is_err());
        assert!(split(&[1, 2, 3], 4, 3).is_err());
        assert!(split(&[], 2, 3).is_err());
        let sh = split(&[9u8; 16], 2, 3).unwrap();
        assert!(combine(&[sh[0].clone(), sh[0].clone()]).is_err());
        assert!(combine(&[sh[0].clone()]).is_err());
    }
}
