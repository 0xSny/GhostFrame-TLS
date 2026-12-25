use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_root) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver in versions {
            let candidate = ver.join("x64").join("rc.exe");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    println!("cargo:rerun-if-changed=installer.manifest");
    println!("cargo:rerun-if-changed=../desktop-max/kestrel.ico");
    println!("cargo:rerun-if-changed=build.rs");

    let icon_path = manifest_dir
        .join("..")
        .join("desktop-max")
        .join("kestrel.ico");
    let manifest_path = manifest_dir.join("installer.manifest");
    let rc_path = out_dir.join("installer_res.rc");
    let res_path = out_dir.join("installer_res.res");

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let mut parts = pkg_ver.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let maj = parts.next().unwrap_or(0);
    let min = parts.next().unwrap_or(0);
    let pat = parts.next().unwrap_or(0);
    let ver_str = format!("{}.{}.{}.0", maj, min, pat);

    let rc_content = format!(
        "1 ICON \"{}\"\n1 24 \"{}\"\n\
1 VERSIONINFO\n\
FILEVERSION {maj},{min},{pat},0\n\
PRODUCTVERSION {maj},{min},{pat},0\n\
FILEFLAGSMASK 0x3fL\n\
FILEFLAGS 0x0L\n\
FILEOS 0x40004L\n\
FILETYPE 0x1L\n\
FILESUBTYPE 0x0L\n\
BEGIN\n\
  BLOCK \"StringFileInfo\"\n\
  BEGIN\n\
    BLOCK \"040904B0\"\n\
    BEGIN\n\
      VALUE \"CompanyName\", \"Kestrel Project\\0\"\n\
      VALUE \"FileDescription\", \"Kestrel Max Setup Installer\\0\"\n\
      VALUE \"FileVersion\", \"{ver_str}\\0\"\n\
      VALUE \"InternalName\", \"kestrel-max-installer\\0\"\n\
      VALUE \"OriginalFilename\", \"Kestrel-Max-Setup.exe\\0\"\n\
      VALUE \"ProductName\", \"Kestrel Max\\0\"\n\
      VALUE \"ProductVersion\", \"{ver_str}\\0\"\n\
    END\n\
  END\n\
  BLOCK \"VarFileInfo\"\n\
  BEGIN\n\
    VALUE \"Translation\", 0x0409, 1200\n\
  END\n\
END\n",
        icon_path.display().to_string().replace('\\', "/"),
        manifest_path.display().to_string().replace('\\', "/")
    );
    fs::write(&rc_path, rc_content).expect("write installer_res.rc");

    let rc_exe = find_rc_exe().unwrap_or_else(|| PathBuf::from("rc.exe"));
    let status = Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .expect("invoke rc.exe to compile installer icon & manifest");
    assert!(status.success(), "rc.exe failed");

    println!("cargo:rustc-link-arg-bin=kestrel-max-installer={}", res_path.display());
}
