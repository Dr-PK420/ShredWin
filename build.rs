//! Build script: embeds the UAC application manifest (requireAdministrator)
//! into the final PE binary via winres, so the app always launches elevated
//! and can reach system-protected paths and raw volume free space.

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    // winres defaults its version resource from CARGO_PKG_VERSION; without
    // this the embedded FileVersion goes stale whenever Cargo.toml is bumped.
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Absolute path: rc.exe is invoked with OUT_DIR as the working
        // directory, so a bare relative name would not resolve.
        let manifest = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("app.manifest");
        let mut res = winres::WindowsResource::new();
        res.set_manifest_file(manifest.to_str().expect("utf-8 manifest path"));
        // Embed the app icon so the exe is fully self-contained:
        // context-menu verbs reference it as "<exe path>,0".
        let ico = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("pkg")
            .join("shredwin.ico");
        if ico.exists() {
            res.set_icon(ico.to_str().expect("utf-8 icon path"));
        } else {
            println!("cargo:warning=no app icon found at {}", ico.display());
        }
        if let Err(e) = res.compile() {
            // Non-fatal: a missing manifest only costs elevation, not correctness.
            println!("cargo:warning=winres failed to embed manifest: {e}");
        }
    }
}