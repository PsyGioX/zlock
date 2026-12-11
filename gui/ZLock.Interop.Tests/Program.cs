// Интероп-тест: тот же Core.cs, что и в GUI, против настоящей библиотеки ядра.
// Автор: PsyGioX | GitHub.com/PsyGioX
using ZLock.App;

var d = Path.Combine(Path.GetTempPath(), "zlock-interop-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(Path.Combine(d, "данные"));
File.WriteAllText(Path.Combine(d, "данные", "файл.txt"), "привет из C#");
var zip = Path.Combine(d, "a.zip");

static void Check(bool ok, string what)
{
    Console.WriteLine($"{(ok ? "ok  " : "FAIL")} {what}");
    if (!ok) Environment.Exit(1);
}

Check(Core.Version.Length > 0, "версия ядра: " + Core.Version);

var k = Core.Keygen(Path.Combine(d, "alice"), "keypassword", false);
Check(File.Exists(k.Pub) && File.Exists(k.Key) && k.Id.Length == 16, "keygen");

Core.Pack([Path.Combine(d, "данные")], zip, Core.FlagPassword | Core.FlagPhrase, null,
          "красный кот ест рыбу", "п@роль-12345", k.Pub);
var info = Core.Info(zip);
Check(info.NeedsPassword && info.NeedsPhrase && info.NeedsKey && !info.NeedsHardware, "info: факторы");
Check(info.Entries.Length == 1 && info.Entries[0] == "данные/файл.txt", "info: Unicode-имена");

var rejected = false;
try { Core.Unpack(zip, Path.Combine(d, "bad"), "красный кот ест рыбу", "неверный", k.Key, "keypassword"); }
catch (ZLockException) { rejected = true; }
Check(rejected && !Directory.Exists(Path.Combine(d, "bad")), "неверный пароль: отказ, ничего не записано");

Core.Unpack(zip, Path.Combine(d, "out"), "Красный  КОТ ест рыбу", "п@роль-12345", k.Key, "keypassword");
Check(File.ReadAllText(Path.Combine(d, "out", "данные", "файл.txt")) == "привет из C#", "полный цикл + нормализация фразы");

var errored = false;
try { Core.Pack([], zip, 0, null, null, null, null); } catch (ZLockException) { errored = true; }
Check(errored, "пустые аргументы → ошибка, без падения");

Console.WriteLine("Все проверки пройдены · GitHub.com/PsyGioX");
