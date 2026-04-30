use std::fs;
use zed_extension_api::{self as zed, DownloadedFileType, Os};

struct EnvGuardExtension {
    cached_binary: Option<String>,
}

impl EnvGuardExtension {
    fn language_server_binary_path(&mut self, worktree: &zed::Worktree) -> zed::Result<String> {
        // Check if already downloaded
        if let Some(path) = &self.cached_binary {
            if fs::metadata(path).map_or(false, |m| m.is_file()) {
                return Ok(path.clone());
            }
        }

        // Check PATH first
        if let Some(path) = worktree.which("env-guard") {
            self.cached_binary = Some(path.clone());
            return Ok(path);
        }

        // Download from GitHub releases
        let (platform, _arch) = zed::current_platform();
        let binary_name = match platform {
            Os::Mac => "env-guard-macos-aarch64",
            Os::Linux => "env-guard-linux-x86_64",
            _ => return Err("Unsupported platform. Install env-guard manually.".into()),
        };

        zed::set_language_server_installation_status(
            &zed::LanguageServerId::new("env-guard"),
            &zed::LanguageServerInstallationStatus::CheckingForUpdate,
        );

        let release = zed::latest_github_release(
            "NaveenGurram/env-guard",
            zed::GithubReleaseOptions {
                require_assets: true,
                pre_release: false,
            },
        )?;

        let asset = release
            .assets
            .iter()
            .find(|a| a.name == binary_name)
            .ok_or_else(|| format!("No asset '{}' found in release {}", binary_name, release.version))?;

        let version_dir = format!("env-guard-{}", release.version);
        let binary_path = format!("{version_dir}/env-guard");

        if !fs::metadata(&binary_path).map_or(false, |m| m.is_file()) {
            zed::set_language_server_installation_status(
                &zed::LanguageServerId::new("env-guard"),
                &zed::LanguageServerInstallationStatus::Downloading,
            );

            zed::download_file(
                &asset.download_url,
                &binary_path,
                DownloadedFileType::Uncompressed,
            )?;

            zed::make_file_executable(&binary_path)?;
        }

        self.cached_binary = Some(binary_path.clone());
        Ok(binary_path)
    }
}

impl zed::Extension for EnvGuardExtension {
    fn new() -> Self {
        Self {
            cached_binary: None,
        }
    }

    fn language_server_command(
        &mut self,
        _language_server_id: &zed::LanguageServerId,
        worktree: &zed::Worktree,
    ) -> zed::Result<zed::Command> {
        let path = self.language_server_binary_path(worktree)?;
        Ok(zed::Command {
            command: path,
            args: vec![],
            env: Default::default(),
        })
    }
}

zed::register_extension!(EnvGuardExtension);
