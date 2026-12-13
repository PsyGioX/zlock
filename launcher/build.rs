// Встраивает иконку и сведения о версии в ZLock.exe (только при сборке под Windows).
// Автор: PsyGioX | GitHub.com/PsyGioX
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../gui/ZLock.App/Assets/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    // та же иконка, что у программы app\ZLock.exe
    res.set_icon("../gui/ZLock.App/Assets/app.ico");
    res.set("ProductName", "ZLock Vault");
    res.set("FileDescription", "ZLock Vault");
    res.set("CompanyName", "PsyGioX");
    res.set("LegalCopyright", "© 2026 PsyGioX — GitHub.com/PsyGioX");
    if let Err(e) = res.compile() {
        // без иконки лаунчер всё равно работает; не роняем сборку
        println!("cargo:warning=не удалось встроить иконку: {e}");
    }
}
