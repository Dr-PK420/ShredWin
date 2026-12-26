//! Build script: embeds the app icon/version resource, and — for release
//! builds only — the UAC application manifest (requireAdministrator), so the
//! shipped exe always launches elevated and can reach system-protected paths
//! and raw-volume free space.
//!
//! Debug and test builds deliberately stay `asInvoker`: the winres resource is
//! linked into every binary of the package (including the `cargo test`
//! harness), so embedding requireAdministrator there would make the test
//! harness refuse to launch from a non-elevated shell (error 740) and would
//! make CI depend on the runner already being elevated. Gating the manifest on
//! the release profile keeps `cargo test` runnable everywhere while the
//! distributed exe still elevates.

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    // winres defaults its version resource from CARGO_PKG_VERSION; without
    // this the embedded FileVersion goes stale whenever Cargo.toml is bumped.
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let mut res = winres::WindowsResource::new();

        // UAC manifest only for the release binary (see the module comment).
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            // Absolute path: rc.exe is invoked with OUT_DIR as the working
            // directory, so a bare relative name would not resolve.
            let manifest = std::path::Path::new(&manifest_dir).join("app.manifest");
            res.set_manifest_file(manifest.to_str().expect("utf-8 manifest path"));
        }

        // Embed the app icon so the exe is fully self-contained:
        // context-menu verbs reference it as "<exe path>,0".
        let ico = std::path::Path::new(&manifest_dir)
            .join("pkg")
            .join("shredwin.ico");
        if ico.exists() {
            res.set_icon(ico.to_str().expect("utf-8 icon path"));
        } else {
            println!("cargo:warning=no app icon found at {}", ico.display());
        }

        if let Err(e) = res.compile() {
            // Non-fatal: a missing resource only costs elevation/icon, not correctness.
            println!("cargo:warning=winres failed to embed resource: {e}");
        }
    }
}
