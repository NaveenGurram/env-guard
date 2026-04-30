use regex::Regex;
use tower_lsp::jsonrpc::Result;
use tower_lsp::lsp_types::*;
use tower_lsp::{Client, LanguageServer, LspService, Server};

struct EnvGuard {
    client: Client,
    rules: Vec<SecretRule>,
}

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

impl EnvGuard {
    fn new(client: Client) -> Self {
        Self {
            client,
            rules: default_rules(),
        }
    }

    fn scan(&self, text: &str) -> Vec<Diagnostic> {
        let mut diagnostics = Vec::new();
        for (line_idx, line) in text.lines().enumerate() {
            // Skip comments that look like documentation/examples
            let trimmed = line.trim();
            if trimmed.starts_with("//") && trimmed.contains("example") {
                continue;
            }

            for rule in &self.rules {
                for mat in rule.pattern.find_iter(line) {
                    diagnostics.push(Diagnostic {
                        range: Range {
                            start: Position {
                                line: line_idx as u32,
                                character: mat.start() as u32,
                            },
                            end: Position {
                                line: line_idx as u32,
                                character: mat.end() as u32,
                            },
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
        self.client
            .log_message(MessageType::INFO, "env-guard initialized")
            .await;
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let diags = self.scan(&params.text_document.text);
        self.client
            .publish_diagnostics(params.text_document.uri, diags, None)
            .await;
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        if let Some(change) = params.content_changes.first() {
            let diags = self.scan(&change.text);
            self.client
                .publish_diagnostics(params.text_document.uri, diags, None)
                .await;
        }
    }

    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        if let Some(text) = params.text {
            let diags = self.scan(&text);
            self.client
                .publish_diagnostics(params.text_document.uri, diags, None)
                .await;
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

    let (service, socket) = LspService::new(EnvGuard::new);
    Server::new(stdin, stdout, socket).serve(service).await;
}
