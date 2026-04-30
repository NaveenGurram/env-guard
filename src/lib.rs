use zed_extension_api as zed;

struct EnvGuardExtension;

impl zed::Extension for EnvGuardExtension {
    fn new() -> Self {
        Self
    }

    fn language_server_command(
        &mut self,
        _language_server_id: &zed::LanguageServerId,
        worktree: &zed::Worktree,
    ) -> zed::Result<zed::Command> {
        // Look for env-guard binary in PATH
        let path = worktree
            .which("env-guard")
            .ok_or_else(|| "env-guard not found in PATH. Install with: cargo install --path .".to_string())?;

        Ok(zed::Command {
            command: path,
            args: vec![],
            env: Default::default(),
        })
    }
}

zed::register_extension!(EnvGuardExtension);
