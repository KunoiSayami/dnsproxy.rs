use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(openwrt_profile)");

    // Cargo's PROFILE reports the base profile. The selected profile name
    // is in OUT_DIR: <profile>/build/<package-hash>/out or
    // <profile>/build/<package>/<hash>/out.
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    if out_dir
        .ancestors()
        .skip(2)
        .take(2)
        .any(|dir| dir.ends_with(Path::new("openwrt/build")))
    {
        println!("cargo:rustc-cfg=openwrt_profile");
    }
}
