//! Sets mpp_charge_verify when the mpp the adapter builds against still
//! declares the combined ChargeMethod::verify hook, which its trait required
//! until mpp-rs removed it (tempoxyz/mpp-rs#914). A version check can't tell:
//! the daily run builds against mpp-rs main, which keeps the last release's
//! version.

use std::{env, path::Path, process::Command};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(mpp_charge_verify)");
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=Cargo.lock");

    let output = Command::new(env::var("CARGO").expect("CARGO is set"))
        .args(["metadata", "--format-version", "1", "--offline"])
        // Only this target's crates are sure to be downloaded.
        .args([
            "--filter-platform",
            &env::var("TARGET").expect("TARGET is set"),
        ])
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata prints JSON");
    let manifest = metadata["packages"]
        .as_array()
        .and_then(|packages| packages.iter().find(|package| package["name"] == "mpp"))
        .and_then(|package| package["manifest_path"].as_str())
        .expect("the adapter depends on mpp");
    let charge = Path::new(manifest).with_file_name("src/protocol/traits/charge.rs");
    println!("cargo::rerun-if-changed={}", charge.display());
    let source = match std::fs::read_to_string(&charge) {
        Ok(source) => source,
        // Every release with the hook has this file.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("reading {}: {error}", charge.display()),
    };
    if source
        .lines()
        .any(|line| line.starts_with("    fn verify("))
    {
        println!("cargo::rustc-cfg=mpp_charge_verify");
    }
}
