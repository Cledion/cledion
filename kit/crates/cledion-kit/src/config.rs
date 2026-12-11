//! `audit.toml`: the audit's name, window, privacy level, content setting, region and sources.

use std::path::{Path, PathBuf};

use cledion_redact::PrivacyLevel;
use cledion_traces::SourceKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::failure::{usage, Outcome};
use crate::folder::KEY_ENV;
use crate::records::{major_1, VERSION_PATTERN};

pub const CONFIG_FILE: &str = "audit.toml";
pub const CONFIG_VERSION: &str = "1.1.0";
pub const DEFAULT_REGION: &str = "eu-central-1";
const MAX_NAME_CHARS: usize = 120;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Privacy {
    /// Secrets, email addresses and phone numbers are redacted before anything is stored.
    Strict,
    /// Secrets are redacted; email addresses and phone numbers stay, encrypted, in the store.
    Standard,
}

impl Privacy {
    pub fn level(self) -> PrivacyLevel {
        match self {
            Privacy::Strict => PrivacyLevel::Strict,
            Privacy::Standard => PrivacyLevel::Standard,
        }
    }
}

/// Whether the store keeps the calls' prompt and answer content, as the company chooses.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Content {
    /// No prompt or answer content: counts, models, costs, times, status and input fingerprints.
    None,
    /// Redacted prompt and answer content is stored, encrypted, at the privacy level.
    #[default]
    Redacted,
}

impl Content {
    pub fn stored(self) -> cledion_engine::StoredContent {
        match self {
            Content::None => cledion_engine::StoredContent::None,
            Content::Redacted => cledion_engine::StoredContent::Redacted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub name: String,
    pub window_days: i64,
    /// The window's end (RFC 3339) when it is not the clock: an audit of a past period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_end: Option<String>,
    pub privacy: Privacy,
    /// Absent in a 1.0 file, which reads as `redacted`.
    #[serde(default)]
    pub content: Content,
    pub region: String,
    #[serde(default, rename = "source", skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceEntry>,
}

/// One `[[source]]` as written; keys are named by their environment variables, never given.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id_env: Option<String>,
    /// The company's confirmation that the kit may read this source (the text `init` writes).
    #[serde(default)]
    pub consent: bool,
}

/// One key of an API source: the engine's name for it and the variable that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceKey {
    pub name: &'static str,
    pub env: String,
    pub required: bool,
}

/// A source checked against its kind.
#[derive(Debug, Clone)]
pub enum Source {
    Api {
        kind: SourceKind,
        name: String,
        host: String,
        keys: Vec<SourceKey>,
        consent: bool,
    },
    Files {
        kind: SourceKind,
        name: String,
        path: PathBuf,
        /// The path as `audit.toml` writes it, which a refusal names.
        given: String,
        consent: bool,
    },
}

impl Source {
    pub fn kind(&self) -> SourceKind {
        match self {
            Source::Api { kind, .. } | Source::Files { kind, .. } => *kind,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Source::Api { name, .. } | Source::Files { name, .. } => name,
        }
    }

    pub fn consent(&self) -> bool {
        match self {
            Source::Api { consent, .. } | Source::Files { consent, .. } => *consent,
        }
    }

    /// The store's reference to where the keys are kept: the variables' names.
    pub fn secret_ref(&self) -> Option<String> {
        match self {
            Source::Api { keys, .. } => Some(format!(
                "env:{}",
                keys.iter()
                    .map(|k| k.env.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            )),
            Source::Files { .. } => None,
        }
    }
}

fn bad(field: &str) -> crate::failure::Failure {
    usage(
        "config_invalid",
        format!("{CONFIG_FILE}: {field} is missing or not valid"),
    )
}

fn env_name(value: &Option<String>, field: &str) -> Outcome<String> {
    let name = value.as_deref().ok_or_else(|| bad(field))?;
    if name == KEY_ENV {
        return Err(usage(
            "config_invalid",
            format!("{CONFIG_FILE}: {field} names the store key's variable; name the source's own"),
        ));
    }
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if ok {
        Ok(name.to_string())
    } else {
        Err(bad(field))
    }
}

/// Where the fields of `audit.toml` are described, as a path in the kit's repository.
const FIELDS_DOC: &str = "kit/crates/cledion-kit/SKILL.md (step 2) and kit/README.md \
                          (Connecting traces) in the kit's repository";

/// The parser's reason (its first line, control characters dropped) without any value from the
/// file: a value may be a key pasted in the wrong place. Serde's "invalid type: string \"…\",
/// expected a boolean" becomes "a string is there, where a boolean belongs"; any other quoted
/// span is cut. What a field expects comes from the tool, never from the file, so it stays.
fn without_values(message: &str) -> String {
    let first: String = message
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let expected = first
        .rsplit_once(", expected ")
        .map(|(_, e)| e.to_owned())
        .unwrap_or_else(|| "another value".to_owned());
    let kind = |rest: &str| {
        rest.split(|c: char| c.is_whitespace() || c == ',')
            .next()
            .filter(|k| k.chars().all(|c| c.is_ascii_alphabetic()) && !k.is_empty())
            .unwrap_or("value")
            .to_owned()
    };
    if let Some(rest) = first.strip_prefix("invalid type: ") {
        return format!("a {} is there, where {expected} belongs", kind(rest));
    }
    if let Some(rest) = first.strip_prefix("invalid value: ") {
        return format!(
            "the {} there is not one it takes: expected {expected}",
            kind(rest)
        );
    }
    if first.starts_with("unknown variant") {
        return format!("the value there is not one it takes: expected {expected}");
    }
    if let Some(rest) = first.strip_prefix("invalid length ") {
        return format!("a list of the wrong length is there: expected {}", {
            rest.rsplit_once(", expected ")
                .map_or("another length", |(_, e)| e)
        });
    }
    // Anything else: every quoted span cut, so no value can pass.
    let mut out = String::new();
    let mut quoted = false;
    for c in first.chars() {
        match c {
            '"' if quoted => {
                quoted = false;
                out.push_str("\"…\"");
            }
            '"' => quoted = true,
            _ if !quoted => out.push(c),
            _ => {}
        }
    }
    out
}

/// Why `audit.toml` does not parse, for a person: the line, the field on it, the parser's
/// reason without any value ([`without_values`]), and where the fields are described. A
/// backslash on that line is the Windows path the README warns of. The value is never quoted.
fn toml_problem(text: &str, e: &toml::de::Error) -> String {
    let at = e.span().map_or(0, |s| s.start).min(text.len());
    let number = text
        .get(..at)
        .map_or(1, |before| before.matches('\n').count() + 1);
    let line = text.lines().nth(number - 1).unwrap_or("");
    let field = line
        .split_once('=')
        .map(|(key, _)| key.trim())
        .filter(|k| {
            !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        })
        .map_or(String::new(), |k| format!(" (`{k}`)"));
    let reason = without_values(e.message());
    let windows = if line.contains('\\') {
        "; in a double-quoted string a backslash starts an escape: write a Windows path with / \
         or in single quotes ('C:\\Users\\...')"
    } else {
        ""
    };
    format!(
        "{CONFIG_FILE} is not valid at line {number}{field}: {reason}{windows}; its fields are \
         described in {FIELDS_DOC}"
    )
}

impl AuditConfig {
    pub fn new(
        name: &str,
        window_days: i64,
        privacy: Privacy,
        content: Content,
        region: &str,
    ) -> AuditConfig {
        AuditConfig {
            schema_version: CONFIG_VERSION.to_string(),
            name: name.trim().to_string(),
            window_days,
            window_end: None,
            privacy,
            content,
            region: region.trim().to_string(),
            sources: Vec::new(),
        }
    }

    pub fn read(dir: &Path) -> Outcome<AuditConfig> {
        let text = std::fs::read_to_string(dir.join(CONFIG_FILE))
            .map_err(|_| usage("config_invalid", format!("{CONFIG_FILE} cannot be read")))?;
        let config: AuditConfig =
            toml::from_str(&text).map_err(|e| usage("config_invalid", toml_problem(&text, &e)))?;
        config.check()?;
        Ok(config)
    }

    /// Every field in range, the sources included.
    pub fn check(&self) -> Outcome<()> {
        if !major_1(&self.schema_version) {
            return Err(bad("schema_version"));
        }
        if self.name.trim().is_empty() || self.name.chars().count() > MAX_NAME_CHARS {
            return Err(bad("name"));
        }
        if !(1..=365).contains(&self.window_days) {
            return Err(bad("window_days (1 to 365)"));
        }
        if self.region.trim().is_empty() {
            return Err(bad("region"));
        }
        self.window_end()?;
        self.sources(Path::new("."))?;
        Ok(())
    }

    pub fn window_end(&self) -> Outcome<Option<OffsetDateTime>> {
        self.window_end
            .as_deref()
            .map(|t| OffsetDateTime::parse(t, &Rfc3339).map_err(|_| bad("window_end")))
            .transpose()
    }

    /// The sources, checked by kind; a file source's relative path is taken from `dir`.
    pub fn sources(&self, dir: &Path) -> Outcome<Vec<Source>> {
        let sources = self
            .sources
            .iter()
            .map(|e| e.source(dir))
            .collect::<Outcome<Vec<Source>>>()?;
        let mut seen = std::collections::HashSet::new();
        for s in &sources {
            if !seen.insert((s.kind().as_db(), s.name().to_string())) {
                return Err(bad(
                    "source name (two sources of one kind need different names)",
                ));
            }
        }
        Ok(sources)
    }
}

fn key(name: &'static str, env: String, required: bool) -> SourceKey {
    SourceKey {
        name,
        env,
        required,
    }
}

/// The person's home folder, from `HOME` (or `USERPROFILE` on Windows).
fn home_folder() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// A file source's path: absolute as it is, `~` or `~/…` under the home folder (as a shell reads
/// it), anything else under the audit folder `dir`.
fn source_path(dir: &Path, path: &str, home: Option<&Path>) -> PathBuf {
    if let Some(home) = home {
        if path == "~" {
            return home.to_path_buf();
        }
        if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
            return home.join(rest);
        }
    }
    dir.join(path)
}

impl SourceEntry {
    fn source(&self, dir: &Path) -> Outcome<Source> {
        let kind = SourceKind::from_db(&self.kind).ok_or_else(|| bad("source kind"))?;
        let name = cledion_engine::source_name(self.name.as_deref().unwrap_or(""), kind);
        if kind.is_file() {
            let any_api = self.host.is_some()
                || self.public_key_env.is_some()
                || self.secret_key_env.is_some()
                || self.api_key_env.is_some()
                || self.app_key_env.is_some()
                || self.tenant_id_env.is_some();
            if any_api {
                return Err(bad("a file source's fields (path only)"));
            }
            let path = self
                .path
                .as_deref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| bad("source path"))?;
            return Ok(Source::Files {
                kind,
                name,
                path: source_path(dir, path, home_folder().as_deref()),
                given: path.to_owned(),
                consent: self.consent,
            });
        }
        if self.path.is_some() {
            return Err(bad("an API source's fields (no path)"));
        }
        let host = self
            .host
            .clone()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| bad("source host"))?;
        let unused = |set: &[&Option<String>]| set.iter().any(|v| v.is_some());
        let keys = match kind {
            SourceKind::Langfuse => {
                if unused(&[&self.api_key_env, &self.app_key_env, &self.tenant_id_env]) {
                    return Err(bad("langfuse keys (public_key_env, secret_key_env)"));
                }
                vec![
                    key(
                        "public_key",
                        env_name(&self.public_key_env, "public_key_env")?,
                        true,
                    ),
                    key(
                        "secret_key",
                        env_name(&self.secret_key_env, "secret_key_env")?,
                        true,
                    ),
                ]
            }
            SourceKind::Langsmith => {
                if unused(&[
                    &self.public_key_env,
                    &self.secret_key_env,
                    &self.app_key_env,
                ]) {
                    return Err(bad("langsmith keys (api_key_env, tenant_id_env)"));
                }
                let mut keys = vec![key(
                    "api_key",
                    env_name(&self.api_key_env, "api_key_env")?,
                    true,
                )];
                // Named, the tenant is required: a key scoped to an organisation is refused
                // without it, and the refusal would blame a key that is right.
                if self.tenant_id_env.is_some() {
                    keys.push(key(
                        "tenant_id",
                        env_name(&self.tenant_id_env, "tenant_id_env")?,
                        true,
                    ));
                }
                keys
            }
            SourceKind::Datadog => {
                if unused(&[
                    &self.public_key_env,
                    &self.secret_key_env,
                    &self.tenant_id_env,
                ]) {
                    return Err(bad("datadog keys (api_key_env, app_key_env)"));
                }
                vec![
                    key("api_key", env_name(&self.api_key_env, "api_key_env")?, true),
                    key("app_key", env_name(&self.app_key_env, "app_key_env")?, true),
                ]
            }
            SourceKind::Otel | SourceKind::Bedrock | SourceKind::Vertex => {
                return Err(bad("source kind"))
            }
        };
        Ok(Source::Api {
            kind,
            name,
            host,
            keys,
            consent: self.consent,
        })
    }
}

/// `content = "none"` in words, as the refusals and `probe` say it: they read only `audit.toml`,
/// so they state the setting, never what the store holds.
pub const CONTENT_NONE_SETTING: &str = "content: none (audit.toml sets content = \"none\": a read \
    stores no prompt or answer content, by design)";

/// The content setting in words, as `init` and `read` say it.
pub fn content_line(content: Content) -> String {
    match content {
        Content::None => {
            "content: none (no prompt or answer content is stored: counts, models, costs, times \
             and status, and a keyed fingerprint of each input to count repeats, deleted at close)"
                .to_string()
        }
        Content::Redacted => {
            "content: redacted (redacted prompt and answer content is stored, encrypted)"
                .to_string()
        }
    }
}

/// What `init` writes above the settings: how to add a source and what consent means.
pub fn header(api_consent: &str, file_consent: &str) -> String {
    format!(
        "# The audit's settings (cledion-audit). Sources name the environment variables that hold\n\
         # their keys, never the keys. Add one [[source]] per source, for example:\n\
         #\n\
         # [[source]]\n\
         # kind = \"langfuse\"\n\
         # host = \"https://cloud.langfuse.com\"\n\
         # public_key_env = \"LANGFUSE_PUBLIC_KEY\"\n\
         # secret_key_env = \"LANGFUSE_SECRET_KEY\"\n\
         # consent = true\n\
         #\n\
         # [[source]]\n\
         # kind = \"otel\"            # or bedrock, vertex: exported files\n\
         # path = \"/path/to/export\"  # a folder or one file; relative to this folder\n\
         # consent = true\n\
         #\n\
         # consent = true says, for an API source: {api_consent}\n\
         # For files: {file_consent}\n\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Outcome<AuditConfig> {
        let c: AuditConfig = toml::from_str(text).map_err(|_| bad("toml"))?;
        c.check()?;
        Ok(c)
    }

    const HEAD: &str = "schema_version = \"1.0.0\"\nname = \"A\"\nwindow_days = 30\n\
        privacy = \"strict\"\nregion = \"eu-central-1\"\n";

    #[test]
    fn sources_name_environment_variables_and_are_checked_by_kind() {
        let c = parse(&format!(
            "{HEAD}[[source]]\nkind = \"langfuse\"\nhost = \"https://cloud.langfuse.com\"\n\
             public_key_env = \"LANGFUSE_PUBLIC_KEY\"\nsecret_key_env = \"LANGFUSE_SECRET_KEY\"\n\
             consent = true\n[[source]]\nkind = \"otel\"\npath = \"exports\"\n"
        ))
        .unwrap();
        let sources = c.sources(Path::new("/audit")).unwrap();
        assert_eq!(
            sources[0].secret_ref().as_deref(),
            Some("env:LANGFUSE_PUBLIC_KEY,LANGFUSE_SECRET_KEY")
        );
        match &sources[1] {
            Source::Files {
                path,
                consent,
                name,
                ..
            } => {
                assert_eq!(path, &Path::new("/audit").join("exports"));
                assert!(!consent);
                assert_eq!(name, "OpenTelemetry");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_wrong_setting_is_a_usage_error_naming_the_field_only() {
        for (text, field) in [
            (HEAD.replace("30", "0"), "window_days"),
            (HEAD.replace("1.0.0", "1.invalid"), "schema_version"),
            (HEAD.replace("strict", "loose"), "toml"),
            (format!("{HEAD}secret = \"x\"\n"), "toml"),
            (format!("{HEAD}window_end = \"yesterday\"\n"), "window_end"),
            (
                format!("{HEAD}[[source]]\nkind = \"otel\"\npath = \"x\"\nhost = \"h\"\n"),
                "file source",
            ),
            (
                format!(
                    "{HEAD}[[source]]\nkind = \"langfuse\"\nhost = \"https://h\"\n\
                     public_key_env = \"pk-lf-1234\"\nsecret_key_env = \"S\"\n"
                ),
                "public_key_env",
            ),
            (
                format!("{HEAD}[[source]]\nkind = \"datadog\"\nhost = \"https://h\"\n"),
                "api_key_env",
            ),
            (format!("{HEAD}[[source]]\nkind = \"ftp\"\n"), "kind"),
            (
                format!(
                    "{HEAD}[[source]]\nkind = \"datadog\"\nhost = \"https://h\"\n\
                     api_key_env = \"CLEDION_AUDIT_KEY\"\napp_key_env = \"DD_APP\"\n"
                ),
                "store key",
            ),
        ] {
            let e = parse(&text).unwrap_err();
            assert_eq!(e.code(), "config_invalid");
            assert!(e.to_string().contains(field), "{e} / {field}");
            assert!(!e.to_string().contains("pk-lf-1234"));
        }
    }

    /// A source's `path` that starts with `~` is under the home folder, as a shell reads it, not a
    /// folder named `~` in the audit folder.
    #[test]
    fn a_path_from_the_home_folder_is_read_from_it() {
        let home = Path::new("/home/someone");
        let audit = Path::new("/audit");
        assert_eq!(
            source_path(audit, "~/traces/otel", Some(home)),
            home.join("traces/otel")
        );
        assert_eq!(source_path(audit, "~", Some(home)), home.to_path_buf());
        assert_eq!(
            source_path(audit, "exports", Some(home)),
            audit.join("exports")
        );
        assert_eq!(
            source_path(audit, "/data/x", Some(home)),
            Path::new("/data/x")
        );
        assert_eq!(source_path(audit, "~/t", None), audit.join("~/t"));
    }

    /// A LangSmith source that names `tenant_id_env` needs that variable set: a key scoped to an
    /// organisation is refused without it, and "the source refused the keys" would send the
    /// person to check a key that is right. `read` refuses an unset required variable with
    /// `source_key_missing`, naming it.
    #[test]
    fn a_tenant_variable_named_is_required() {
        let c = parse(&format!(
            "{HEAD}[[source]]\nkind = \"langsmith\"\nhost = \"https://api.smith.langchain.com\"\n\
             api_key_env = \"LS_KEY\"\ntenant_id_env = \"LS_TENANT\"\nconsent = true\n"
        ))
        .unwrap();
        let sources = c.sources(Path::new("/audit")).unwrap();
        let Source::Api { keys, .. } = &sources[0] else {
            panic!("{:?}", sources[0]);
        };
        let tenant = keys.iter().find(|k| k.name == "tenant_id").unwrap();
        assert_eq!(tenant.env, "LS_TENANT");
        assert!(tenant.required);
    }

    #[test]
    fn what_init_writes_reads_back() {
        let c = AuditConfig::new(
            "Spring audit",
            30,
            Privacy::Strict,
            Content::None,
            DEFAULT_REGION,
        );
        let text = format!("{}{}", header("a", "b"), toml::to_string(&c).unwrap());
        assert!(text.contains("content = \"none\"\n"), "{text}");
        let back = parse(&text).unwrap();
        assert_eq!(back.name, "Spring audit");
        assert_eq!(back.privacy, Privacy::Strict);
        assert_eq!(back.content, Content::None);
        assert!(back.sources.is_empty());
    }

    #[test]
    fn a_1_0_file_reads_as_redacted_and_an_unknown_content_is_a_usage_error() {
        assert_eq!(parse(HEAD).unwrap().content, Content::Redacted);
        let none = parse(&format!("{HEAD}content = \"none\"\n")).unwrap();
        assert_eq!(none.content, Content::None);
        let e = parse(&format!("{HEAD}content = \"everything\"\n")).unwrap_err();
        assert_eq!((e.code(), e.exit()), ("config_invalid", 2));
    }
}
