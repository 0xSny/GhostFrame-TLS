use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if !kits_root.is_dir() {
        return None;
    }
    let mut versions: Vec<PathBuf> = fs::read_dir(kits_root)
        .ok()?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        let cand = ver.join("x64").join("rc.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../cmd/gft-client-gui/kestrel.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir
        .join("..")
        .join("cmd")
        .join("gft-client-gui")
        .join("kestrel.ico");
    let manifest_path = manifest_dir.join("app.manifest");

    if !ico_path.is_file() || !manifest_path.is_file() {
        return;
    }

    let rc_content = format!(
        "1 ICON \"{}\"\n1 24 \"{}\"\n",
        ico_path.display().to_string().replace('\\', "\\\\"),
        manifest_path.display().to_string().replace('\\', "\\\\")
    );
    let rc_file = out_dir.join("kestrel_max.rc");
    let res_file = out_dir.join("kestrel_max.res");
    if fs::write(&rc_file, rc_content).is_err() {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        return;
    };
    let status = Command::new(rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status();
    if let Ok(st) = status {
        if st.success() && res_file.is_file() {
            println!("cargo:rustc-link-arg={}", res_file.display());
        }
    }
}
