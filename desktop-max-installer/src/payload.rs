use flate2::read::ZlibDecoder;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

pub const ARCHIVE_MAGIC: &[u8; 4] = b"KSLA";
pub const TRAILER_MAGIC: &[u8; 8] = b"KSLMPKG1";
pub const TRAILER_SIZE: usize = 72;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailerFooter {
    pub stub_len: u64,
    pub payload_len: u64,
    pub payload_sha256: [u8; 32],
    pub version: String,
}

#[derive(Debug, Clone)]
pub struct PayloadEntry {
    pub name: String,
    pub sha256: [u8; 32],
    pub data: Vec<u8>,
}

pub struct PackageBlob {
    pub trailer: TrailerFooter,
    pub entries: Vec<PayloadEntry>,
}

pub fn parse_trailer_bytes(buf: &[u8]) -> Result<TrailerFooter, String> {
    if buf.len() != TRAILER_SIZE {
        return Err("无效的尾部元数据长度".into());
    }
    if &buf[0..8] != TRAILER_MAGIC {
        return Err("未检测到 KSLMPKG1 安装包载荷标识".into());
    }
    let stub_len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let payload_len = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let mut payload_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(&buf[24..56]);
    let ver_bytes = &buf[56..72];
    let ver_end = ver_bytes.iter().position(|&b| b == 0).unwrap_or(16);
    let version = String::from_utf8_lossy(&ver_bytes[..ver_end])
        .trim()
        .to_string();
    Ok(TrailerFooter {
        stub_len,
        payload_len,
        payload_sha256,
        version,
    })
}

pub fn inspect_trailer(exe_path: &Path) -> Result<Option<TrailerFooter>, String> {
    let mut file =
        File::open(exe_path).map_err(|e| format!("无法打开安装包文件: {e}"))?;
    let total_len = file
        .metadata()
        .map_err(|e| format!("读取文件大小失败: {e}"))?
        .len();
    if total_len < TRAILER_SIZE as u64 {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-(TRAILER_SIZE as i64)))
        .map_err(|e| format!("定位尾部元数据失败: {e}"))?;
    let mut ftr = [0u8; TRAILER_SIZE];
    file.read_exact(&mut ftr)
        .map_err(|e| format!("读取尾部元数据失败: {e}"))?;
    if &ftr[0..8] != TRAILER_MAGIC {
        return Ok(None);
    }
    let trailer = parse_trailer_bytes(&ftr)?;
    if trailer.stub_len + trailer.payload_len + TRAILER_SIZE as u64 != total_len {
        return Err(format!(
            "安装包结构校验失败：长度不匹配（预期 {}，实际 {}）",
            trailer.stub_len + trailer.payload_len + TRAILER_SIZE as u64,
            total_len
        ));
    }
    Ok(Some(trailer))
}

pub fn load_package_from_file(exe_path: &Path) -> Result<PackageBlob, String> {
    let trailer = inspect_trailer(exe_path)?
        .ok_or_else(|| "当前程序不包含安装载荷（已处于卸载模式）".to_string())?;
    let mut file =
        File::open(exe_path).map_err(|e| format!("无法打开安装包文件: {e}"))?;
    file.seek(SeekFrom::Start(trailer.stub_len))
        .map_err(|e| format!("定位压缩载荷失败: {e}"))?;

    let mut compressed = vec![0u8; trailer.payload_len as usize];
    file.read_exact(&mut compressed)
        .map_err(|e| format!("读取压缩载荷失败: {e}"))?;

    let actual_sum: [u8; 32] = Sha256::digest(&compressed).into();
    if actual_sum != trailer.payload_sha256 {
        return Err("安装包载荷 SHA-256 校验失败，文件可能已损坏".into());
    }

    let mut dec = ZlibDecoder::new(&compressed[..]);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw)
        .map_err(|e| format!("解压安装载荷失败: {e}"))?;

    let entries = parse_archive(&raw)?;
    Ok(PackageBlob { trailer, entries })
}

pub fn parse_archive(raw: &[u8]) -> Result<Vec<PayloadEntry>, String> {
    if raw.len() < 8 || &raw[0..4] != ARCHIVE_MAGIC {
        return Err("无效的内部归档格式".into());
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    let mut pos = 8usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 2 > raw.len() {
            return Err("归档头损坏（文件名长度越界）".into());
        }
        let name_len = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + name_len + 8 + 32 > raw.len() {
            return Err("归档条目元数据越界".into());
        }
        let name = std::str::from_utf8(&raw[pos..pos + name_len])
            .map_err(|_| "归档文件名不是合法 UTF-8".to_string())?
            .to_string();
        pos += name_len;
        let data_len = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        if pos + data_len > raw.len() {
            return Err(format!("文件 {} 数据区越界", name));
        }
        let data = raw[pos..pos + data_len].to_vec();
        pos += data_len;
        let actual: [u8; 32] = Sha256::digest(&data).into();
        if actual != sha256 {
            return Err(format!("组件 {} SHA-256 校验失败", name));
        }
        entries.push(PayloadEntry { name, sha256, data });
    }
    Ok(entries)
}

/// Write a component atomically via `.tmp` with SHA-256 verification and 10x300ms lock retry.
pub fn write_component_atomic(target_path: &Path, data: &[u8], expected_sha: &[u8; 32]) -> Result<(), String> {
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp_path = target_path.with_extension("exe.tmp");
    let mut f = File::create(&tmp_path).map_err(|e| format!("创建临时文件失败: {e}"))?;
    f.write_all(data)
        .map_err(|e| format!("写入临时文件失败: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("落盘临时文件失败: {e}"))?;
    drop(f);

    let written = fs::read(&tmp_path).map_err(|e| format!("回读校验失败: {e}"))?;
    let actual: [u8; 32] = Sha256::digest(&written).into();
    if &actual != expected_sha {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("{} 写入后校验不一致", target_path.display()));
    }

    let mut last_err = None;
    for _ in 0..10 {
        match fs::rename(&tmp_path, target_path) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(300));
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    Err(format!(
        "替换 {} 失败（文件可能仍被占用）: {}",
        target_path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// Extract pure Stub PE bytes [0..stub_len] as standalone Uninstall.exe.
pub fn extract_clean_uninstaller(setup_exe: &Path, out_uninstaller: &Path, stub_len: u64) -> Result<(), String> {
    let mut src = File::open(setup_exe).map_err(|e| format!("读取自身句柄失败: {e}"))?;
    let mut stub_buf = vec![0u8; stub_len as usize];
    src.read_exact(&mut stub_buf)
        .map_err(|e| format!("读取纯卸载器 Stub 失败: {e}"))?;
    let expected: [u8; 32] = Sha256::digest(&stub_buf).into();
    write_component_atomic(out_uninstaller, &stub_buf, &expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;

    fn make_synthetic_package(stub: &[u8], entries: &[(&str, &[u8])], version: &str) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(ARCHIVE_MAGIC);
        raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (name, data) in entries {
            let nb = name.as_bytes();
            raw.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            raw.extend_from_slice(nb);
            raw.extend_from_slice(&(data.len() as u64).to_le_bytes());
            let sum: [u8; 32] = Sha256::digest(data).into();
            raw.extend_from_slice(&sum);
            raw.extend_from_slice(data);
        }

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&raw).unwrap();
        let compressed = enc.finish().unwrap();
        let payload_sha: [u8; 32] = Sha256::digest(&compressed).into();

        let mut footer = [0u8; TRAILER_SIZE];
        footer[0..8].copy_from_slice(TRAILER_MAGIC);
        footer[8..16].copy_from_slice(&(stub.len() as u64).to_le_bytes());
        footer[16..24].copy_from_slice(&(compressed.len() as u64).to_le_bytes());
        footer[24..56].copy_from_slice(&payload_sha);
        let vb = version.as_bytes();
        let copy_len = vb.len().min(16);
        footer[56..56 + copy_len].copy_from_slice(&vb[..copy_len]);

        let mut pkg = Vec::new();
        pkg.extend_from_slice(stub);
        pkg.extend_from_slice(&compressed);
        pkg.extend_from_slice(&footer);
        pkg
    }

    #[test]
    fn roundtrip_load_and_extract_uninstaller() {
        let tmp = std::env::temp_dir().join(format!("ksl_pkg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let stub = b"MZ-STUB-BINARY-HEADER";
        let pkg_bytes = make_synthetic_package(
            stub,
            &[
                ("Kestrel-Max.exe", b"GUI-PAYLOAD"),
                ("kestrel-max-core.exe", b"CORE-PAYLOAD"),
                ("kestrel-max-svc.exe", b"SVC-PAYLOAD"),
            ],
            "4.2.18",
        );
        let pkg_path = tmp.join("Setup.exe");
        fs::write(&pkg_path, &pkg_bytes).unwrap();

        let loaded = load_package_from_file(&pkg_path).expect("load package");
        assert_eq!(loaded.trailer.version, "4.2.18");
        assert_eq!(loaded.entries.len(), 3);
        assert_eq!(loaded.entries[0].name, "Kestrel-Max.exe");
        assert_eq!(loaded.entries[1].data, b"CORE-PAYLOAD");

        let uninst_path = tmp.join("Uninstall.exe");
        extract_clean_uninstaller(&pkg_path, &uninst_path, loaded.trailer.stub_len)
            .expect("extract uninstaller");
        assert_eq!(fs::read(&uninst_path).unwrap(), stub);
        assert!(inspect_trailer(&uninst_path).unwrap().is_none());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_corrupted_payload() {
        let tmp = std::env::temp_dir().join(format!("ksl_pkg_bad_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let stub = b"MZ-STUB";
        let mut pkg_bytes = make_synthetic_package(stub, &[("a.exe", b"1234")], "4.2.18");
        pkg_bytes[stub.len() + 1] ^= 0x55;
        let pkg_path = tmp.join("BadSetup.exe");
        fs::write(&pkg_path, &pkg_bytes).unwrap();

        let err = load_package_from_file(&pkg_path).err().unwrap();
        assert!(err.contains("SHA-256"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
