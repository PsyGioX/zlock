// Системный генератор случайных чисел — GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// В rand 0.10 `OsRng` заменён фаллибельным `SysRng`. Для ключей и солей сбой ОС-энтропии —
// фатальная ситуация, а не повод продолжить со слабыми значениями, поэтому ошибка здесь
// превращается в панику (как раньше у `OsRng`). Реализация `TryRng<Error = Infallible>` даёт
// и `rand::Rng` (fill_bytes, next_u64), и `CryptoRng` автоматически.
use rand::rand_core::{TryCryptoRng, TryRng};
use rand::rngs::SysRng;
use std::convert::Infallible;

#[derive(Clone, Copy, Debug, Default)]
pub struct OsRng;

fn sys() -> SysRng {
    SysRng
}

impl TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(sys().try_next_u32().expect("OS random source failed"))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(sys().try_next_u64().expect("OS random source failed"))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        sys().try_fill_bytes(dst).expect("OS random source failed");
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

#[cfg(test)]
mod tests {
    use super::OsRng;
    use rand::Rng;

    #[test]
    fn produces_different_bytes() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        OsRng.fill_bytes(&mut a);
        OsRng.fill_bytes(&mut b);
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(OsRng.next_u64(), OsRng.next_u64());
    }
}
