// zlock — защита от порчи данных: файл чётности Reed-Solomon (как PAR2) рядом с архивом
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Файл `<архив>.par` хранит SHA-256 каждого блока архива и блоки чётности Reed-Solomon (GF(2^8)).
// Архив режется на блоки по 64 КиБ; блоки группами (до 200 блоков данных) защищены `p` блоками чётности.
// Хеши позволяют точно узнать, КАКИЕ блоки повреждены (стёртые позиции), а RS восстанавливает их содержимое.
// Любая группа переживает потерю до `p` блоков (данных и чётности вместе). Усечённый и «раздутый» файл тоже чинится.
//
// Формат (все числа little-endian):
//   "ZLPAR1\0\0" ‖ file_len u64 ‖ shard_size u32 ‖ group_data u16 ‖ parity_per_group u16     — заголовок, 24 байта
//   SHA-256 всех блоков данных (по порядку) ‖ SHA-256 всех блоков чётности (группа за группой)
//   блоки чётности (группа за группой, по shard_size байт)
//   SHA-256("zlock-par-v1" ‖ заголовок ‖ таблица хешей)                                       — трейлер
// Трейлер защищает заголовок и таблицу хешей; блоки чётности защищены своими хешами из этой таблицы,
// поэтому повреждённый блок чётности просто считается стёртым, а не делает весь файл `.par` негодным.
// Последний блок данных дополняется нулями до shard_size (хеш считается по дополненному блоку).
//
// Память: за раз обрабатывается одна группа (не более ~255 блоков), весь архив в память не читается.

use crate::tr;
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"ZLPAR1\0\0";
const TRAILER_TAG: &[u8] = b"zlock-par-v1";
const HEADER_LEN: usize = 24;
const HASH_LEN: usize = 32;
/// Размер блока по умолчанию.
pub const DEFAULT_SHARD: usize = 64 * 1024;
const MAX_SHARD: usize = 16 * 1024 * 1024;
/// Больше 200 блоков данных в группе не берём; всего в группе не более 255 блоков (предел GF(2^8)).
const MAX_GROUP: usize = 200;
const MAX_TOTAL: usize = 255;

/// Итог проверки или ремонта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Всего блоков: данные + чётность.
    pub total_shards: usize,
    /// Повреждённые или отсутствующие блоки (данные и чётность вместе).
    pub damaged_shards: usize,
    /// true — архив был исправлен и записан.
    pub repaired: bool,
    /// true — повреждений не больше, чем может исправить чётность в каждой группе.
    pub recoverable: bool,
    /// Лишние байты в конце архива сверх исходной длины (их ремонт отрезает).
    pub trailing_bytes: u64,
}

fn sha(buf: &[u8]) -> [u8; HASH_LEN] {
    Sha256::digest(buf).into()
}

fn bad_sidecar() -> anyhow::Error {
    anyhow!(tr!(
        "the parity file is corrupted or is not a zlock parity file",
        "файл чётности повреждён или это не файл чётности zlock"
    ))
}

/// Размер группы и число блоков чётности для заданного процента (всего в группе ≤ 255 блоков).
fn group_params(percent: u8) -> (usize, usize) {
    let pct = usize::from(percent.clamp(1, 50));
    let mut g = MAX_GROUP;
    loop {
        let p = (g * pct).div_ceil(100).max(1);
        if g + p <= MAX_TOTAL || g == 1 {
            return (g, p);
        }
        g -= 1;
    }
}

/// Раскладка: все числа выводятся из заголовка `.par`.
#[derive(Clone, Copy, Debug)]
struct Layout {
    file_len: u64,
    shard: usize,
    group_data: usize,
    parity: usize,
    n_data: usize,
    n_groups: usize,
}

impl Layout {
    fn new(file_len: u64, shard: usize, group_data: usize, parity: usize) -> Result<Self> {
        if file_len == 0
            || !(1..=MAX_SHARD).contains(&shard)
            || !(1..=MAX_GROUP).contains(&group_data)
            || parity == 0
            || group_data + parity > MAX_TOTAL
        {
            return Err(bad_sidecar());
        }
        let n_data = usize::try_from(file_len.div_ceil(shard as u64)).map_err(|_| bad_sidecar())?;
        Ok(Self {
            file_len,
            shard,
            group_data,
            parity,
            n_data,
            n_groups: n_data.div_ceil(group_data),
        })
    }

    fn n_parity(&self) -> usize {
        self.n_groups * self.parity
    }

    fn hashes_len(&self) -> usize {
        HASH_LEN * (self.n_data + self.n_parity())
    }

    fn parity_offset(&self) -> u64 {
        (HEADER_LEN + self.hashes_len()) as u64
    }

    /// Полный размер файла `.par` (None — переполнение: заведомо мусорный заголовок).
    fn sidecar_len(&self) -> Option<u64> {
        let total = HEADER_LEN as u128
            + HASH_LEN as u128 * (self.n_data as u128 + self.n_parity() as u128)
            + self.n_parity() as u128 * self.shard as u128
            + HASH_LEN as u128;
        u64::try_from(total).ok()
    }

    /// (первый блок группы, число блоков данных в группе)
    fn group_range(&self, g: usize) -> (usize, usize) {
        let start = g * self.group_data;
        (start, self.group_data.min(self.n_data - start))
    }

    /// Настоящая длина блока данных (последний может быть короче shard).
    fn expected_len(&self, i: usize) -> usize {
        let off = i as u64 * self.shard as u64;
        (self.file_len - off).min(self.shard as u64) as usize
    }

    fn header(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..8].copy_from_slice(MAGIC);
        h[8..16].copy_from_slice(&self.file_len.to_le_bytes());
        h[16..20].copy_from_slice(&(self.shard as u32).to_le_bytes());
        h[20..22].copy_from_slice(&(self.group_data as u16).to_le_bytes());
        h[22..24].copy_from_slice(&(self.parity as u16).to_le_bytes());
        h
    }
}

fn trailer(header: &[u8], hashes: &[u8]) -> [u8; HASH_LEN] {
    let mut h = Sha256::new();
    h.update(TRAILER_TAG);
    h.update(header);
    h.update(hashes);
    h.finalize().into()
}

/// Код Рида—Соломона на матрице Коши над GF(2^8) (многочлен 0x11B): любые `d` из `d + p` блоков восстанавливают данные.
/// Строка j матрицы чётности, столбец i: 1 / ((d + j) ^ i); все `d + p ≤ 256` элементов различны, поэтому любая
/// квадратная подматрица обратима. Собственная реализация вместо крейта reed-solomon-erasure (он тянул
/// неподдерживаемые instant и lru с уязвимостью, RUSTSEC-2024-0384 и RUSTSEC-2026-0253).
mod gf {
    pub fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0u8;
        for _ in 0..8 {
            r ^= a & 0u8.wrapping_sub(b & 1);
            let hi = a >> 7;
            a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(hi));
            b >>= 1;
        }
        r
    }

    pub fn inv(a: u8) -> u8 {
        // a^254; inv(0) = 0 (вызывающий код 0 не передаёт)
        let mut r = 1u8;
        let mut base = a;
        let mut e = 254u32;
        while e > 0 {
            if e & 1 == 1 {
                r = mul(r, base);
            }
            base = mul(base, base);
            e >>= 1;
        }
        r
    }

    /// Таблица умножения на константу.
    pub fn table(c: u8) -> [u8; 256] {
        let mut t = [0u8; 256];
        for (x, v) in t.iter_mut().enumerate() {
            *v = mul(c, x as u8);
        }
        t
    }

    /// acc ^= c * src
    pub fn mul_add(acc: &mut [u8], src: &[u8], c: u8) {
        if c == 0 {
            return;
        }
        let t = table(c);
        for (a, s) in acc.iter_mut().zip(src) {
            *a ^= t[*s as usize];
        }
    }
}

fn cauchy(d: usize, j: usize, i: usize) -> u8 {
    gf::inv(((d + j) ^ i) as u8)
}

fn rs_check(d: usize, p: usize) -> Result<()> {
    if d == 0 || p == 0 || d + p > 256 {
        bail!("reed-solomon: invalid shard counts ({d}+{p})");
    }
    Ok(())
}

fn rs_encode(d: usize, data: &[Vec<u8>], parity: &mut [Vec<u8>]) -> Result<()> {
    rs_check(d, parity.len())?;
    if data.len() != d {
        bail!("reed-solomon: wrong data shard count");
    }
    for (j, out) in parity.iter_mut().enumerate() {
        out.iter_mut().for_each(|b| *b = 0);
        for (i, sh) in data.iter().enumerate() {
            gf::mul_add(out, sh, cauchy(d, j, i));
        }
    }
    Ok(())
}

/// `shards`: d блоков данных, затем p блоков чётности; `None` = потерян. Восстанавливает только данные.
fn rs_reconstruct_data(d: usize, p: usize, shards: &mut [Option<Vec<u8>>]) -> Result<()> {
    rs_check(d, p)?;
    if shards.len() != d + p {
        bail!("reed-solomon: wrong shard count");
    }
    let missing: Vec<usize> = (0..d).filter(|&i| shards[i].is_none()).collect();
    if missing.is_empty() {
        return Ok(());
    }
    let avail: Vec<usize> = (0..p)
        .filter(|&j| shards[d + j].is_some())
        .take(missing.len())
        .collect();
    if avail.len() < missing.len() {
        bail!(
            "too few intact blocks: {} lost, {} parity available",
            missing.len(),
            avail.len()
        );
    }
    let m = missing.len();
    let len = shards.iter().flatten().map(Vec::len).next().unwrap_or(0);
    // правые части: parity_j минус вклад известных блоков данных
    let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(m);
    for &j in &avail {
        let mut r = shards[d + j].clone().unwrap_or_default();
        for i in (0..d).filter(|i| shards[*i].is_some()) {
            if let Some(sh) = &shards[i] {
                gf::mul_add(&mut r, sh, cauchy(d, j, i));
            }
        }
        rhs.push(r);
    }
    // матрица m×m и её обращение методом Гаусса—Жордана
    let mut a: Vec<Vec<u8>> = avail
        .iter()
        .map(|&j| missing.iter().map(|&i| cauchy(d, j, i)).collect())
        .collect();
    let mut inv: Vec<Vec<u8>> = (0..m).map(|r| (0..m).map(|c| u8::from(r == c)).collect()).collect();
    for col in 0..m {
        let piv = (col..m)
            .find(|&r| a[r][col] != 0)
            .ok_or_else(|| anyhow!("singular matrix"))?;
        a.swap(col, piv);
        inv.swap(col, piv);
        let k = gf::inv(a[col][col]);
        for c in 0..m {
            a[col][c] = gf::mul(a[col][c], k);
            inv[col][c] = gf::mul(inv[col][c], k);
        }
        for r in 0..m {
            if r != col && a[r][col] != 0 {
                let f = a[r][col];
                for c in 0..m {
                    let (x, y) = (gf::mul(f, a[col][c]), gf::mul(f, inv[col][c]));
                    a[r][c] ^= x;
                    inv[r][c] ^= y;
                }
            }
        }
    }
    for (row, &idx) in missing.iter().enumerate() {
        let mut out = vec![0u8; len];
        for (c, r) in rhs.iter().enumerate() {
            gf::mul_add(&mut out, r, inv[row][c]);
        }
        shards[idx] = Some(out);
    }
    Ok(())
}

/// Открытый и проверенный файл `.par`: заголовок, таблица хешей, трейлер.
struct Sidecar {
    file: File,
    lay: Layout,
    /// Сначала хеши блоков данных, затем хеши блоков чётности.
    hashes: Vec<[u8; HASH_LEN]>,
}

impl Sidecar {
    fn open(path: &Path) -> Result<Self> {
        let mut f = File::open(path).with_context(|| tr!("could not read {}", "не прочитан {}", path.display()))?;
        let len = f.metadata()?.len();
        if len < (HEADER_LEN + HASH_LEN) as u64 {
            return Err(bad_sidecar());
        }
        let mut hdr = [0u8; HEADER_LEN];
        f.read_exact(&mut hdr)?;
        if &hdr[..8] != MAGIC {
            return Err(bad_sidecar());
        }
        let file_len = u64::from_le_bytes(hdr[8..16].try_into()?);
        let shard = u32::from_le_bytes(hdr[16..20].try_into()?) as usize;
        let group_data = u16::from_le_bytes(hdr[20..22].try_into()?) as usize;
        let parity = u16::from_le_bytes(hdr[22..24].try_into()?) as usize;
        let lay = Layout::new(file_len, shard, group_data, parity)?;
        // длина проверяется ДО выделения памяти под таблицу хешей
        if lay.sidecar_len() != Some(len) {
            return Err(bad_sidecar());
        }
        let mut raw = vec![0u8; lay.hashes_len()];
        f.read_exact(&mut raw)?;
        f.seek(SeekFrom::Start(len - HASH_LEN as u64))?;
        let mut tr_bytes = [0u8; HASH_LEN];
        f.read_exact(&mut tr_bytes)?;
        if trailer(&hdr, &raw) != tr_bytes {
            bail!(tr!(
                "the parity file failed its integrity check (header or hash table is damaged)",
                "файл чётности не прошёл проверку целостности (заголовок или таблица хешей повреждены)"
            ));
        }
        let (chunks, rest) = raw.as_chunks::<HASH_LEN>();
        if !rest.is_empty() {
            return Err(bad_sidecar());
        }
        let hashes = chunks.to_vec();
        Ok(Self { file: f, lay, hashes })
    }

    /// Читает блок чётности `j` группы `g`.
    fn read_parity(&mut self, g: usize, j: usize, buf: &mut [u8]) -> Result<()> {
        let idx = g * self.lay.parity + j;
        self.file.seek(SeekFrom::Start(
            self.lay.parity_offset() + idx as u64 * self.lay.shard as u64,
        ))?;
        self.file.read_exact(&mut buf[..self.lay.shard])?;
        Ok(())
    }

    fn parity_hash(&self, g: usize, j: usize) -> &[u8; HASH_LEN] {
        &self.hashes[self.lay.n_data + g * self.lay.parity + j]
    }
}

/// Читает блок данных `i` из архива в `buf` (длина shard), добивая нулями.
/// false — блока нет (файл короче). Лишние байты после `file_len` в содержимое не попадают.
fn read_data_shard(f: &mut File, lay: &Layout, i: usize, actual_len: u64, buf: &mut [u8]) -> Result<bool> {
    let off = i as u64 * lay.shard as u64;
    let expected = lay.expected_len(i);
    if actual_len < off + expected as u64 {
        buf.fill(0);
        return Ok(false);
    }
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(&mut buf[..expected])?;
    buf[expected..lay.shard].fill(0);
    Ok(true)
}

fn default_path(archive: &Path) -> PathBuf {
    let mut s: OsString = archive.as_os_str().to_owned();
    s.push(".par");
    PathBuf::from(s)
}

/// Создаёт файл чётности `<архив>.par` (или `out`). `parity_percent` — 1..=50 % избыточности.
/// Существующий файл не перезаписывается без `force`.
pub fn protect(archive: &Path, parity_percent: u8, out: Option<&Path>, force: bool) -> Result<PathBuf> {
    protect_with(archive, parity_percent, out, force, DEFAULT_SHARD)
}

pub(crate) fn protect_with(
    archive: &Path,
    parity_percent: u8,
    out: Option<&Path>,
    force: bool,
    shard: usize,
) -> Result<PathBuf> {
    let meta =
        fs::metadata(archive).with_context(|| tr!("path not found: {}", "путь не найден: {}", archive.display()))?;
    if !meta.is_file() {
        bail!(tr!("{} is not a file", "{} — не файл", archive.display()));
    }
    let file_len = meta.len();
    if file_len == 0 {
        bail!(tr!(
            "the file is empty: nothing to protect",
            "файл пуст: защищать нечего"
        ));
    }
    let (g_data, g_par) = group_params(parity_percent);
    let lay = Layout::new(file_len, shard, g_data, g_par)?;
    let out = out.map_or_else(|| default_path(archive), Path::to_path_buf);
    if out == archive {
        bail!(tr!(
            "the parity file must not replace the archive",
            "файл чётности не должен совпадать с архивом"
        ));
    }
    if out.exists() && !force {
        bail!(tr!(
            "{} already exists (allow overwriting)",
            "{} уже существует (разрешите перезапись)",
            out.display()
        ));
    }
    let mut tmp_name: OsString = out.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    let file = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| tr!("could not create {}", "не удалось создать {}", tmp.display()))?;
    let result = write_sidecar(archive, file, &lay);
    match result {
        Ok(()) => fs::rename(&tmp, &out)
            .with_context(|| tr!("could not rename {}", "не удалось переименовать {}", tmp.display())),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }?;
    Ok(out)
}

fn write_sidecar(archive: &Path, mut out: File, lay: &Layout) -> Result<()> {
    let mut src = File::open(archive)?;
    let actual = src.metadata()?.len();
    if actual != lay.file_len {
        bail!(tr!(
            "the file changed while the parity was being created",
            "файл изменился во время создания чётности"
        ));
    }
    // Место под заголовок и хеши резервируем сразу: блоки чётности пишутся потоком, хеши заполняются в конце.
    let body_off = lay.parity_offset();
    out.set_len(body_off)?;
    out.seek(SeekFrom::Start(body_off))?;
    let mut data_hashes: Vec<[u8; HASH_LEN]> = Vec::with_capacity(lay.n_data);
    let mut parity_hashes: Vec<[u8; HASH_LEN]> = Vec::with_capacity(lay.n_parity());
    {
        let mut w = BufWriter::new(&mut out);
        for g in 0..lay.n_groups {
            let (start, d) = lay.group_range(g);
            let mut data: Vec<Vec<u8>> = Vec::with_capacity(d);
            for i in start..start + d {
                let mut b = vec![0u8; lay.shard];
                if !read_data_shard(&mut src, lay, i, actual, &mut b)? {
                    bail!(tr!(
                        "the file changed while the parity was being created",
                        "файл изменился во время создания чётности"
                    ));
                }
                data_hashes.push(sha(&b));
                data.push(b);
            }
            let mut parity: Vec<Vec<u8>> = vec![vec![0u8; lay.shard]; lay.parity];
            rs_encode(d, &data, &mut parity)?;
            for p in &parity {
                parity_hashes.push(sha(p));
                w.write_all(p)?;
            }
        }
        w.flush()?;
    }
    let mut table = Vec::with_capacity(lay.hashes_len());
    for h in data_hashes.iter().chain(&parity_hashes) {
        table.extend_from_slice(h);
    }
    let header = lay.header();
    out.seek(SeekFrom::Start(0))?;
    out.write_all(&header)?;
    out.write_all(&table)?;
    out.seek(SeekFrom::End(0))?;
    out.write_all(&trailer(&header, &table))?;
    out.sync_all()?;
    Ok(())
}

struct Scan {
    report: Report,
    data_damaged: usize,
    actual_len: u64,
}

/// Сравнивает архив и блоки чётности с таблицей хешей.
fn scan(archive: &Path, sc: &mut Sidecar) -> Result<Scan> {
    let lay = sc.lay;
    let mut f = File::open(archive).with_context(|| tr!("could not read {}", "не прочитан {}", archive.display()))?;
    let actual_len = f.metadata()?.len();
    let mut buf = vec![0u8; lay.shard];
    let (mut damaged, mut data_damaged, mut recoverable) = (0usize, 0usize, true);
    for g in 0..lay.n_groups {
        let (start, d) = lay.group_range(g);
        let mut bad = 0usize;
        for (i, h) in sc.hashes.iter().enumerate().skip(start).take(d) {
            let ok = read_data_shard(&mut f, &lay, i, actual_len, &mut buf)? && sha(&buf) == *h;
            if !ok {
                bad += 1;
            }
        }
        let mut pbad = 0usize;
        for j in 0..lay.parity {
            sc.read_parity(g, j, &mut buf)?;
            if sha(&buf) != *sc.parity_hash(g, j) {
                pbad += 1;
            }
        }
        damaged += bad + pbad;
        data_damaged += bad;
        if bad > 0 && bad + pbad > lay.parity {
            recoverable = false;
        }
    }
    Ok(Scan {
        report: Report {
            total_shards: lay.n_data + lay.n_parity(),
            damaged_shards: damaged,
            repaired: false,
            recoverable,
            trailing_bytes: actual_len.saturating_sub(lay.file_len),
        },
        data_damaged,
        actual_len,
    })
}

/// Проверяет архив по файлу чётности, ничего не меняя.
/// Ошибка — если сам файл `.par` повреждён (не сошёлся трейлер) или не читается архив.
pub fn verify(archive: &Path, sidecar: &Path) -> Result<Report> {
    let mut sc = Sidecar::open(sidecar)?;
    Ok(scan(archive, &mut sc)?.report)
}

/// Исправляет архив по файлу чётности: запись во временный файл рядом и атомарное переименование.
/// Если повреждений больше, чем может исправить чётность, возвращает ошибку, архив не меняется.
/// Усечённый файл дополняется восстановленными блоками, лишние байты в конце отрезаются.
pub fn repair(archive: &Path, sidecar: &Path) -> Result<Report> {
    let mut sc = Sidecar::open(sidecar)?;
    let s = scan(archive, &mut sc)?;
    if !s.report.recoverable {
        bail!(tr!(
            "too much damage: {} of {} blocks are bad, the parity cannot restore the archive",
            "слишком много повреждений: {} из {} блоков, чётность не может восстановить архив",
            s.report.damaged_shards,
            s.report.total_shards
        ));
    }
    if s.data_damaged == 0 && s.actual_len == sc.lay.file_len {
        return Ok(s.report);
    }
    let mut tmp_name: OsString = archive.as_os_str().to_owned();
    tmp_name.push(".repair-tmp");
    let tmp = PathBuf::from(tmp_name);
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| tr!("could not create {}", "не удалось создать {}", tmp.display()))?;
    match write_repaired(archive, &mut sc, out) {
        Ok(()) => {
            if let Ok(m) = fs::metadata(archive) {
                let _ = fs::set_permissions(&tmp, m.permissions());
            }
            fs::rename(&tmp, archive).with_context(|| {
                tr!(
                    "could not replace the archive with the repaired copy",
                    "не удалось заменить архив исправленной копией"
                )
            })?;
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    Ok(Report {
        repaired: true,
        ..s.report
    })
}

fn write_repaired(archive: &Path, sc: &mut Sidecar, out: File) -> Result<()> {
    let lay = sc.lay;
    let mut src = File::open(archive)?;
    let actual = src.metadata()?.len();
    let mut w = BufWriter::new(out);
    for g in 0..lay.n_groups {
        let (start, d) = lay.group_range(g);
        let mut shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(d + lay.parity);
        let mut missing_data = Vec::new();
        for (i, h) in sc.hashes.iter().enumerate().skip(start).take(d) {
            let mut b = vec![0u8; lay.shard];
            let ok = read_data_shard(&mut src, &lay, i, actual, &mut b)? && sha(&b) == *h;
            if !ok {
                missing_data.push(i - start);
            }
            shards.push(ok.then_some(b));
        }
        for j in 0..lay.parity {
            let mut b = vec![0u8; lay.shard];
            sc.read_parity(g, j, &mut b)?;
            let ok = sha(&b) == *sc.parity_hash(g, j);
            shards.push(ok.then_some(b));
        }
        if !missing_data.is_empty() {
            rs_reconstruct_data(d, lay.parity, &mut shards).map_err(|e| {
                anyhow!(tr!(
                    "could not restore the blocks ({e})",
                    "не удалось восстановить блоки ({e})"
                ))
            })?;
            for &k in &missing_data {
                let ok = shards[k].as_ref().is_some_and(|b| sha(b) == sc.hashes[start + k]);
                if !ok {
                    bail!(tr!(
                        "the restored block does not match its hash: the parity file does not belong to this archive",
                        "восстановленный блок не совпал с хешем: файл чётности не от этого архива"
                    ));
                }
            }
        }
        for (k, s) in shards.iter().take(d).enumerate() {
            let b = s.as_ref().context(tr!("the archive is corrupted", "архив повреждён"))?;
            w.write_all(&b[..lay.expected_len(start + k)])?;
        }
    }
    let f = w.into_inner().map_err(|e| anyhow!(e.to_string()))?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;

    const SHARD: usize = 256;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zlock-par-{tag}-{}", OsRng.next_u64()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_file(d: &Path, len: usize) -> PathBuf {
        let mut data = vec![0u8; len];
        OsRng.fill_bytes(&mut data);
        let p = d.join("a.zlock");
        fs::write(&p, data).unwrap();
        p
    }

    fn corrupt_shards(path: &Path, shards: &[usize]) {
        let mut b = fs::read(path).unwrap();
        for &s in shards {
            b[s * SHARD + 7] ^= 0xA5;
            b[s * SHARD + 100] ^= 0x01;
        }
        fs::write(path, b).unwrap();
    }

    fn setup(tag: &str, len: usize, pct: u8) -> (PathBuf, PathBuf, PathBuf, Vec<u8>) {
        let d = tmpdir(tag);
        let a = make_file(&d, len);
        let par = protect_with(&a, pct, None, false, SHARD).unwrap();
        let orig = fs::read(&a).unwrap();
        (d, a, par, orig)
    }

    #[test]
    fn group_params_fit_gf256() {
        for pct in 1..=50u8 {
            let (g, p) = group_params(pct);
            assert!(
                g >= 1 && p >= 1 && g <= MAX_GROUP && g + p <= MAX_TOTAL,
                "{pct}: {g}+{p}"
            );
        }
        assert_eq!(group_params(10), (200, 20));
        assert_eq!(group_params(0), group_params(1));
    }

    #[test]
    fn clean_file_verifies_with_zero_damage() {
        let (_d, a, par, _) = setup("clean", 300_000, 10);
        let r = verify(&a, &par).unwrap();
        assert_eq!(r.damaged_shards, 0);
        assert!(r.recoverable && !r.repaired && r.trailing_bytes == 0);
        assert_eq!(r.total_shards, 1172 + 6 * 20);
        // ремонт чистого файла ничего не пишет
        let before = fs::metadata(&a).unwrap().modified().unwrap();
        assert!(!repair(&a, &par).unwrap().repaired);
        assert_eq!(fs::metadata(&a).unwrap().modified().unwrap(), before);
    }

    #[test]
    fn repair_roundtrip_multi_group() {
        let (_d, a, par, orig) = setup("rt", 300_000, 10);
        // 6 групп по 200 блоков, до 20 повреждённых блоков на группу; портим в трёх разных группах
        corrupt_shards(&a, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 210, 211, 212, 600, 601, 1171]);
        let v = verify(&a, &par).unwrap();
        assert_eq!(v.damaged_shards, 16);
        assert!(v.recoverable);
        let r = repair(&a, &par).unwrap();
        assert!(r.repaired && r.recoverable);
        assert_eq!(sha(&fs::read(&a).unwrap()), sha(&orig));
        assert_eq!(verify(&a, &par).unwrap().damaged_shards, 0);
    }

    #[test]
    fn damaged_parity_shards_count_as_erasures() {
        let (_d, a, par, orig) = setup("pdam", 100_000, 10);
        // портим блок чётности в самом файле .par (за таблицей хешей) и блоки данных
        let lay = Sidecar::open(&par).unwrap().lay;
        let mut p = fs::read(&par).unwrap();
        let off = lay.parity_offset() as usize + 3 * SHARD + 5;
        p[off] ^= 0xFF;
        fs::write(&par, p).unwrap();
        corrupt_shards(&a, &[1, 2, 3]);
        let v = verify(&a, &par).unwrap();
        assert_eq!(v.damaged_shards, 4);
        assert!(repair(&a, &par).unwrap().repaired);
        assert_eq!(sha(&fs::read(&a).unwrap()), sha(&orig));
    }

    #[test]
    fn over_budget_is_error_and_archive_untouched() {
        // 1 % → 2 блока чётности на группу
        let (d, a, par, _) = setup("over", 40_000, 1);
        corrupt_shards(&a, &[3, 4, 5]);
        let damaged = fs::read(&a).unwrap();
        let v = verify(&a, &par).unwrap();
        assert!(!v.recoverable);
        assert!(repair(&a, &par).is_err());
        assert_eq!(fs::read(&a).unwrap(), damaged);
        assert!(!d.join("a.zlock.repair-tmp").exists());
    }

    #[test]
    fn truncated_and_extended_files_are_repaired() {
        let (_d, a, par, orig) = setup("trunc", 300_000, 10);
        let f = OpenOptions::new().write(true).open(&a).unwrap();
        f.set_len(orig.len() as u64 - 3000).unwrap(); // ≈ 12 блоков с хвоста
        drop(f);
        let v = verify(&a, &par).unwrap();
        assert!(v.damaged_shards >= 11 && v.recoverable);
        assert!(repair(&a, &par).unwrap().repaired);
        assert_eq!(fs::read(&a).unwrap(), orig);

        // лишний хвост
        let mut ext = orig.clone();
        ext.extend_from_slice(&[0xEE; 777]);
        fs::write(&a, ext).unwrap();
        let v = verify(&a, &par).unwrap();
        assert_eq!((v.damaged_shards, v.trailing_bytes), (0, 777));
        assert!(repair(&a, &par).unwrap().repaired);
        assert_eq!(fs::read(&a).unwrap(), orig);
    }

    #[test]
    fn corrupted_sidecar_is_rejected() {
        let (_d, a, par, _) = setup("side", 50_000, 10);
        let good = fs::read(&par).unwrap();
        // трейлер, таблица хешей, заголовок, усечение, чужой файл
        for pos in [good.len() - 1, HEADER_LEN + 5, 9, 17] {
            let mut b = good.clone();
            b[pos] ^= 1;
            fs::write(&par, &b).unwrap();
            assert!(verify(&a, &par).is_err(), "pos {pos}");
            assert!(repair(&a, &par).is_err(), "pos {pos}");
        }
        fs::write(&par, &good[..good.len() - 1]).unwrap();
        assert!(verify(&a, &par).is_err());
        fs::write(&par, b"definitely not a parity file at all, just text").unwrap();
        assert!(verify(&a, &par).is_err());
    }

    #[test]
    fn refuses_to_overwrite_without_force() {
        let (_d, a, par, _) = setup("force", 10_000, 10);
        assert!(protect_with(&a, 10, None, false, SHARD).is_err());
        assert!(protect_with(&a, 10, None, true, SHARD).is_ok());
        assert_eq!(par, default_path(&a));
        assert!(protect_with(&a, 10, Some(&a), true, SHARD).is_err());
    }

    #[test]
    fn empty_file_and_foreign_sidecar() {
        let d = tmpdir("empty");
        let e = d.join("e.zlock");
        fs::write(&e, b"").unwrap();
        assert!(protect_with(&e, 10, None, false, SHARD).is_err());
        // .par от другого архива: ремонт не должен «восстановить» чужие данные
        let a = make_file(&d, 20_000);
        let par = protect_with(&a, 10, None, false, SHARD).unwrap();
        let b = d.join("b.zlock");
        let mut data = vec![0u8; 20_000];
        OsRng.fill_bytes(&mut data);
        fs::write(&b, data).unwrap();
        let v = verify(&b, &par).unwrap();
        assert!(!v.recoverable);
        assert!(repair(&b, &par).is_err());
    }

    #[test]
    fn default_shard_size_roundtrip() {
        let d = tmpdir("def");
        let a = make_file(&d, 500_000);
        let orig = fs::read(&a).unwrap();
        let par = protect(&a, 20, None, false).unwrap();
        let mut b = orig.clone();
        b[70_000] ^= 1;
        b[300_000] ^= 1;
        fs::write(&a, b).unwrap();
        assert_eq!(verify(&a, &par).unwrap().damaged_shards, 2);
        assert!(repair(&a, &par).unwrap().repaired);
        assert_eq!(fs::read(&a).unwrap(), orig);
    }
}
