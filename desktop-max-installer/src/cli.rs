use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    Auto,
    Uninstall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub silent: bool,
    pub mode: RunMode,
    pub install_dir: Option<PathBuf>,
    pub install_tun_svc: bool,
    pub create_desktop: bool,
    pub auto_start: bool,
    pub launch_after: bool,
    pub purge_data: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            silent: false,
            mode: RunMode::Auto,
            install_dir: None,
            install_tun_svc: true,
            create_desktop: true,
            auto_start: true,
            launch_after: false,
            purge_data: false,
        }
    }
}

pub fn parse_args<I, S>(args: I) -> CliOptions
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = CliOptions::default();
    let mut iter = args.into_iter().skip(1);
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref().trim();
        let lower = arg.to_ascii_lowercase();
        match lower.as_str() {
            "--silent" | "/s" | "-s" => opts.silent = true,
            "--uninstall" | "/uninstall" => opts.mode = RunMode::Uninstall,
            "--no-tun-svc" => opts.install_tun_svc = false,
            "--no-desktop" => opts.create_desktop = false,
            "--autostart" => opts.auto_start = true,
            "--no-autostart" => opts.auto_start = false,
            "--launch" => opts.launch_after = true,
            "--purge-data" => opts.purge_data = true,
            "--dir" | "/d" => {
                if let Some(next) = iter.next() {
                    let trimmed = next.as_ref().trim().trim_matches('"');
                    if !trimmed.is_empty() {
                        opts.install_dir = Some(PathBuf::from(trimmed));
                    }
                }
            }
            _ => {
                if let Some(rest) = arg.strip_prefix("--dir=") {
                    let trimmed = rest.trim().trim_matches('"');
                    if !trimmed.is_empty() {
                        opts.install_dir = Some(PathBuf::from(trimmed));
                    }
                } else if let Some(rest) = arg.strip_prefix("/D=") {
                    let trimmed = rest.trim().trim_matches('"');
                    if !trimmed.is_empty() {
                        opts.install_dir = Some(PathBuf::from(trimmed));
                    }
                }
            }
        }
    }
    opts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_silent_upgrade_flags() {
        let opts = parse_args([
            "Kestrel-Max-Setup.exe",
            "--silent",
            "--dir",
            r"D:\Apps\Kestrel Max",
            "--no-desktop",
            "--no-autostart",
            "--no-tun-svc",
            "--launch",
        ]);
        assert!(opts.silent);
        assert_eq!(opts.mode, RunMode::Auto);
        assert_eq!(opts.install_dir, Some(PathBuf::from(r"D:\Apps\Kestrel Max")));
        assert!(!opts.create_desktop);
        assert!(!opts.auto_start);
        assert!(!opts.install_tun_svc);
        assert!(opts.launch_after);
    }

    #[test]
    fn parses_silent_uninstall_flags() {
        let opts = parse_args([
            "Uninstall.exe",
            "/S",
            "--uninstall",
            "--purge-data",
            "--dir=C:\\Program Files\\Kestrel Max",
        ]);
        assert!(opts.silent);
        assert_eq!(opts.mode, RunMode::Uninstall);
        assert!(opts.purge_data);
        assert_eq!(
            opts.install_dir,
            Some(PathBuf::from(r"C:\Program Files\Kestrel Max"))
        );
    }
}
