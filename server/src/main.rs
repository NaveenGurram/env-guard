use regex::Regex;
use tower_lsp::jsonrpc::Result;
use tower_lsp::lsp_types::*;
use tower_lsp::{Client, LanguageServer, LspService, Server};

struct SecretRule {
    name: &'static str,
    pattern: Regex,
    severity: DiagnosticSeverity,
}

fn default_rules() -> Vec<SecretRule> {
    vec![
        SecretRule {
            name: "AWS Access Key ID",
            pattern: Regex::new(r"(?i)(AKIA[0-9A-Z]{16})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "AWS Secret Access Key",
            pattern: Regex::new(r#"(?i)(?:aws_secret_access_key|secret_?key)\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?"#).unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Generic API Key",
            pattern: Regex::new(r#"(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["']([A-Za-z0-9_\-]{20,})["']"#).unwrap(),
            severity: DiagnosticSeverity::WARNING,
        },
        SecretRule {
            name: "Generic Secret/Token",
            pattern: Regex::new(r#"(?i)(?:secret|token|password|passwd|pwd)\s*[=:]\s*["']([^"'\s]{8,})["']"#).unwrap(),
            severity: DiagnosticSeverity::WARNING,
        },
        SecretRule {
            name: "Private Key",
            pattern: Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "GitHub Token",
            pattern: Regex::new(r"(?i)(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Slack Token",
            pattern: Regex::new(r"(xox[bpors]-[0-9]{10,}-[A-Za-z0-9-]+)").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "OpenAI API Key",
            pattern: Regex::new(r"(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-proj-[A-Za-z0-9_\-]{80,})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Anthropic/Claude API Key",
            pattern: Regex::new(r"(sk-ant-api03-[A-Za-z0-9_\-]{93})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Google AI/Gemini API Key",
            pattern: Regex::new(r"(AIzaSy[A-Za-z0-9_\-]{33})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Hugging Face Token",
            pattern: Regex::new(r"(hf_[A-Za-z0-9]{34})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Cohere API Key",
            pattern: Regex::new(r#"(?i)(?:cohere[_-]?(?:api[_-]?)?key)\s*[=:]\s*["']?([A-Za-z0-9]{40})["']?"#).unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Replicate API Token",
            pattern: Regex::new(r"(r8_[A-Za-z0-9]{37})").unwrap(),
            severity: DiagnosticSeverity::ERROR,
        },
        SecretRule {
            name: "Generic High-Entropy String",
            pattern: Regex::new(r#"(?i)(?:key|secret|token|password|credential)\s*[=:]\s*["']([A-Za-z0-9+/=_\-]{32,})["']"#).unwrap(),
            severity: DiagnosticSeverity::HINT,
        },
    ]
}

fn scan(rules: &[SecretRule], text: &str) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") && trimmed.contains("example") {
            continue;
        }
        for rule in rules {
            for mat in rule.pattern.find_iter(line) {
                diagnostics.push(Diagnostic {
                    range: Range {
                        start: Position { line: line_idx as u32, character: mat.start() as u32 },
                        end: Position { line: line_idx as u32, character: mat.end() as u32 },
                    },
                    severity: Some(rule.severity),
                    source: Some("env-guard".into()),
                    message: format!("Possible {} detected — avoid committing secrets", rule.name),
                    ..Default::default()
                });
            }
        }
    }
    diagnostics
}

struct EnvGuard {
    client: Client,
    rules: Vec<SecretRule>,
}

#[tower_lsp::async_trait]
impl LanguageServer for EnvGuard {
    async fn initialize(&self, _: InitializeParams) -> Result<InitializeResult> {
        Ok(InitializeResult {
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Options(
                    TextDocumentSyncOptions {
                        open_close: Some(true),
                        change: Some(TextDocumentSyncKind::FULL),
                        save: Some(TextDocumentSyncSaveOptions::SaveOptions(SaveOptions {
                            include_text: Some(true),
                        })),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        self.client.log_message(MessageType::INFO, "env-guard initialized").await;
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let diags = scan(&self.rules, &params.text_document.text);
        self.client.publish_diagnostics(params.text_document.uri, diags, None).await;
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        if let Some(change) = params.content_changes.first() {
            let diags = scan(&self.rules, &change.text);
            self.client.publish_diagnostics(params.text_document.uri, diags, None).await;
        }
    }

    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        if let Some(text) = params.text {
            let diags = scan(&self.rules, &text);
            self.client.publish_diagnostics(params.text_document.uri, diags, None).await;
        }
    }

    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let (service, socket) = LspService::new(|client| EnvGuard { client, rules: default_rules() });
    Server::new(stdin, stdout, socket).serve(service).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect(text: &str) -> Vec<String> {
        let rules = default_rules();
        scan(&rules, text).iter().map(|d| d.message.clone()).collect()
    }

    fn has_match(text: &str, expected_name: &str) -> bool {
        detect(text).iter().any(|m| m.contains(expected_name))
    }

    fn no_match(text: &str) -> bool {
        detect(text).is_empty()
    }

    // --- AWS ---
    #[test]
    fn detects_aws_access_key() {
        assert!(has_match("AKIAIOSFODNN7EXAMPLE1", "AWS Access Key ID"));
    }

    #[test]
    fn detects_aws_secret_key() {
        assert!(has_match(
            r#"aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY""#,
            "AWS Secret Access Key"
        ));
    }

    // --- OpenAI ---
    #[test]
    fn detects_openai_project_key() {
        let key = format!("sk-proj-{}", "a".repeat(80));
        assert!(has_match(&key, "OpenAI"));
    }

    // --- Anthropic ---
    #[test]
    fn detects_anthropic_key() {
        let key = format!("sk-ant-api03-{}", "a".repeat(93));
        assert!(has_match(&key, "Anthropic"));
    }

    // --- Google/Gemini ---
    #[test]
    fn detects_gemini_key() {
        assert!(has_match("AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q", "Google"));
    }

    // --- GitHub ---
    #[test]
    fn detects_github_pat() {
        let token = format!("ghp_{}", "A".repeat(36));
        assert!(has_match(&token, "GitHub"));
    }

    // --- Hugging Face ---
    #[test]
    fn detects_hf_token() {
        let token = format!("hf_{}", "A".repeat(34));
        assert!(has_match(&token, "Hugging Face"));
    }

    // --- Slack ---
    #[test]
    fn detects_slack_token() {
        // Build token dynamically to avoid GitHub push protection
        let token = format!("xoxb-{}-{}", "0".repeat(10), "A".repeat(15));
        assert!(has_match(&token, "Slack"));
    }

    // --- Replicate ---
    #[test]
    fn detects_replicate_token() {
        let token = format!("r8_{}", "A".repeat(37));
        assert!(has_match(&token, "Replicate"));
    }

    // --- Private Key ---
    #[test]
    fn detects_rsa_private_key() {
        assert!(has_match("-----BEGIN RSA PRIVATE KEY-----", "Private Key"));
    }

    #[test]
    fn detects_generic_private_key() {
        assert!(has_match("-----BEGIN PRIVATE KEY-----", "Private Key"));
    }

    // --- Generic patterns ---
    #[test]
    fn detects_generic_api_key() {
        assert!(has_match(r#"api_key = "sk-some-long-api-key-value-here""#, "Generic API Key"));
    }

    #[test]
    fn detects_password() {
        assert!(has_match(r#"password = "supersecretpassword""#, "Generic Secret"));
    }

    // --- Safe content ---
    #[test]
    fn ignores_safe_values() {
        assert!(no_match("DATABASE_HOST = localhost"));
        assert!(no_match("PORT = 3000"));
        assert!(no_match("DEBUG = true"));
    }

    #[test]
    fn ignores_example_comments() {
        assert!(no_match("// example: AKIAIOSFODNN7EXAMPLE1"));
    }

    // --- Line position ---
    #[test]
    fn reports_correct_line_number() {
        let text = "line one\nline two\nAKIAIOSFODNN7EXAMPLE1\nline four";
        let rules = default_rules();
        let diags = scan(&rules, text);
        assert!(!diags.is_empty());
        assert_eq!(diags[0].range.start.line, 2);
    }
}
