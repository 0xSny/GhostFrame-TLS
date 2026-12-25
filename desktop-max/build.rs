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
    println!("cargo:rerun-if-changed=kestrel.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("kestrel.ico");
    let manifest_path = manifest_dir.join("app.manifest");

    if !ico_path.is_file() || !manifest_path.is_file() {
        return;
    }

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
      VALUE \"FileDescription\", \"Kestrel Max Desktop Client\\0\"\n\
      VALUE \"FileVersion\", \"{ver_str}\\0\"\n\
      VALUE \"InternalName\", \"kestrel-max\\0\"\n\
      VALUE \"OriginalFilename\", \"Kestrel-Max.exe\\0\"\n\
      VALUE \"ProductName\", \"Kestrel Max\\0\"\n\
      VALUE \"ProductVersion\", \"{ver_str}\\0\"\n\
    END\n\
  END\n\
  BLOCK \"VarFileInfo\"\n\
  BEGIN\n\
    VALUE \"Translation\", 0x0409, 1200\n\
  END\n\
END\n",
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
