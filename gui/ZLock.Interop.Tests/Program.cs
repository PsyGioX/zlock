// Интероп-тест: тот же Core.cs, что и в GUI, против настоящей библиотеки ядра.
// Автор: PsyGioX | GitHub.com/PsyGioX
using ZLock.App;

var d = Path.Combine(Path.GetTempPath(), "zlock-interop-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(Path.Combine(d, "data"));
File.WriteAllText(Path.Combine(d, "data", "file.txt"), "привет из C#");
var zip = Path.Combine(d, "a.zip");

static void Check(bool ok, string what)
{
    Console.WriteLine($"{(ok ? "ok  " : "FAIL")} {what}");
    if (!ok) Environment.Exit(1);
}

Check(Core.Version.Length > 0, "версия ядра: " + Core.Version);

var k = Core.Keygen(Path.Combine(d, "alice"), "keypassword", false);
Check(File.Exists(k.Pub) && File.Exists(k.Key) && k.Id.Length == 16, "keygen");

// просим a.zip — получаем a.zlock (собственное расширение)
zip = Core.Pack([Path.Combine(d, "data")], zip, Core.FlagPassword | Core.FlagPhrase, null,
                "красный кот ест рыбу", "п@роль-12345", k.Pub);
Check(zip.EndsWith("a.zlock") && File.Exists(zip) && !File.Exists(Path.Combine(d, "a.zip")), "расширение .zlock");
var info = Core.Info(zip);
Check(!info.Generic, "info: архив zlock не помечен как обычный ZIP");
Check(info.NeedsPassword && info.NeedsPhrase && info.NeedsKey && !info.NeedsHardware, "info: факторы");
Check(info.Hidden && info.Entries.Length == 0, "info: имена и число файлов скрыты до распаковки");

var rejected = false;
try { Core.Unpack(zip, Path.Combine(d, "bad"), "красный кот ест рыбу", "неверный", k.Key, "keypassword"); }
catch (ZLockException) { rejected = true; }
Check(rejected && !Directory.Exists(Path.Combine(d, "bad")), "неверный пароль: отказ, ничего не записано");

Core.Unpack(zip, Path.Combine(d, "out"), "Красный  КОТ ест рыбу", "п@роль-12345", k.Key, "keypassword");
Check(File.ReadAllText(Path.Combine(d, "out", "data", "file.txt")) == "привет из C#", "полный цикл + нормализация фразы");

// обычный (не zlock) ZIP, созданный стандартными средствами .NET
var plainDir = Path.Combine(d, "plain");
Directory.CreateDirectory(plainDir);
File.WriteAllText(Path.Combine(plainDir, "plain.txt"), "обычный zip");
var plainZip = Path.Combine(d, "plain.zip");
System.IO.Compression.ZipFile.CreateFromDirectory(plainDir, plainZip);
var plainInfo = Core.Info(plainZip);
Check(plainInfo.Generic && !plainInfo.NeedsPassword && plainInfo.Entries.Length == 1, "info: обычный ZIP");
Core.Unpack(plainZip, Path.Combine(d, "plain-out"), null, null, null, null);
Check(File.ReadAllText(Path.Combine(d, "plain-out", "plain.txt")) == "обычный zip", "распаковка обычного ZIP");

var errored = false;
try { Core.Pack([], zip, 0, null, null, null, null); } catch (ZLockException) { errored = true; }
Check(errored, "пустые аргументы → ошибка, без падения");

// форматы 7z / tar.gz / zip и необязательный SHA-256
foreach (var (fmt, ext, pw) in new[] { ("7z", ".7z", "п@роль-12345"), ("zip", ".zip", "п@роль-12345"), ("tar.gz", ".tar.gz", (string?)null) })
{
    var outFile = Core.Pack([Path.Combine(d, "data")], Path.Combine(d, "fmt-" + fmt.Replace('.', '_') + ext),
        pw is null ? 0u : Core.FlagPassword | Core.FlagSha256, null, null, pw, null, fmt);
    var fi = Core.Info(outFile);
    Check(fi.Generic && fi.NeedsPassword == (pw is not null), "info: " + fmt);
    var dst = Path.Combine(d, "out-" + fmt.Replace('.', '_'));
    Core.Unpack(outFile, dst, null, pw, null, null, pw is not null);
    Check(File.ReadAllText(Path.Combine(dst, "data", "file.txt")) == "привет из C#", "полный цикл: " + fmt);
}
var shaFile = Path.Combine(d, "fmt-7z.7z");
Check(Core.Sha256(shaFile).Length == 64, "sha256 файла");
File.AppendAllText(shaFile, "x");
var shaRejected = false;
try { Core.Unpack(shaFile, Path.Combine(d, "sha-bad"), null, "п@роль-12345", null, null, true); }
catch (ZLockException) { shaRejected = true; }
Check(shaRejected && !Directory.Exists(Path.Combine(d, "sha-bad")), "SHA-256 не совпал: ничего не распаковано");

Console.WriteLine("Все проверки пройдены · GitHub.com/PsyGioX");
