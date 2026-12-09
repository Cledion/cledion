//! The libraries the scan knows, and the calls of each that reach a model (the scan's table,
//! with the names and import paths of Trusera's `ai-bom` that fit it: see `kit/NOTICE`).
//!
//! A call is known by its resolved path: the import it starts from, then the attributes and
//! calls after it. `openai.OpenAI().chat.completions.create` is a method of a client the code
//! built with `OpenAI()`; `litellm.completion` is a module's function.

use crate::walk::Lang;

/// How the scan reads a library's arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    OpenAi,
    Anthropic,
    /// boto3's `bedrock-runtime` client.
    Bedrock,
    /// `@aws-sdk/client-bedrock-runtime`'s command objects.
    BedrockCommand,
    /// `google.genai` and `@google/genai`.
    GoogleGenai,
    /// `vertexai`'s and `google.generativeai`'s `GenerativeModel(...)`.
    GenerativeModel,
    Ollama,
    LiteLlm,
    LangChain,
    LlamaIndex,
    Vercel,
}

/// A call the catalog knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub family: Family,
    pub library: &'static str,
    /// The provider when the library fixes it; the site works it out otherwise.
    pub provider: Option<&'static str>,
    pub method: String,
    /// The client or model class, for LangChain and LlamaIndex.
    pub class: String,
    /// The base the method is called on, with the chain's calls stripped.
    pub base: String,
}

const OPENAI_METHODS: [&str; 7] = [
    ".chat.completions.create",
    ".chat.completions.parse",
    ".beta.chat.completions.parse",
    ".responses.create",
    ".responses.parse",
    ".completions.create",
    ".embeddings.create",
];
const ANTHROPIC_PY_METHODS: [&str; 6] = [
    ".messages.create",
    ".messages.stream",
    ".messages.parse",
    ".beta.messages.create",
    ".beta.messages.stream",
    ".beta.messages.parse",
];
const ANTHROPIC_JS_METHODS: [&str; 4] = [
    ".messages.create",
    ".messages.stream",
    ".beta.messages.create",
    ".beta.messages.stream",
];

/// For a call on an object the scan cannot follow (a parameter, an attribute set elsewhere):
/// the client library a file imports, and the client its distinctive methods belong to.
const PY_CLIENTS: [(&str, &str, &[&str]); 2] = [
    ("anthropic", "anthropic.Anthropic()", &ANTHROPIC_PY_METHODS),
    ("openai", "openai.OpenAI()", &OPENAI_METHODS),
];
const JS_CLIENTS: [(&str, &str, &[&str]); 2] = [
    (
        "@anthropic-ai/sdk",
        "@anthropic-ai/sdk()",
        &ANTHROPIC_JS_METHODS,
    ),
    ("openai", "openai()", &OPENAI_METHODS),
];

/// The path a call on an unfollowed object stands for, when the file imports a client library
/// and the call ends in one of that client's methods (`client.messages.create` in a file that
/// imports `anthropic`). `imported` says whether the file imports a module.
pub fn imported_client(lang: Lang, chain: &str, imported: &dyn Fn(&str) -> bool) -> Option<String> {
    let clients: &[(&str, &str, &[&str])] = if lang.is_python() {
        &PY_CLIENTS
    } else {
        &JS_CLIENTS
    };
    let chain = &without_response_views(chain);
    for (module, base, methods) in clients {
        if !imported(module) {
            continue;
        }
        // The longest method first: `.beta.messages.create` before `.messages.create`.
        let mut ms: Vec<&str> = methods.to_vec();
        ms.sort_by_key(|m| std::cmp::Reverse(m.len()));
        if let Some(m) = ms
            .into_iter()
            .find(|m| chain.ends_with(m) && chain.len() > m.len())
        {
            return Some(format!("{base}{m}"));
        }
    }
    None
}
const BEDROCK_METHODS: [&str; 4] = [
    ".invoke_model",
    ".invoke_model_with_response_stream",
    ".converse",
    ".converse_stream",
];
const BEDROCK_COMMANDS: [&str; 4] = [
    "InvokeModelCommand",
    "InvokeModelWithResponseStreamCommand",
    "ConverseCommand",
    "ConverseStreamCommand",
];
const GENAI_PY_METHODS: [&str; 4] = [
    ".models.generate_content",
    ".models.generate_content_stream",
    ".aio.models.generate_content",
    ".aio.models.generate_content_stream",
];
const GENAI_JS_METHODS: [&str; 2] = [".models.generateContent", ".models.generateContentStream"];
const OLLAMA_METHODS: [&str; 4] = [".chat", ".generate", ".embed", ".embeddings"];
const LC_PY_METHODS: [&str; 6] = [
    ".invoke", ".ainvoke", ".batch", ".abatch", ".stream", ".astream",
];
const LC_JS_METHODS: [&str; 3] = [".invoke", ".batch", ".stream"];
/// The chat classes of LangChain's provider packages.
pub const LC_CLASSES: [&str; 8] = [
    "ChatOpenAI",
    "AzureChatOpenAI",
    "ChatAnthropic",
    "ChatBedrock",
    "ChatBedrockConverse",
    "ChatVertexAI",
    "ChatGoogleGenerativeAI",
    "ChatOllama",
];
const LLAMA_METHODS: [&str; 5] = [
    ".complete",
    ".chat",
    ".acomplete",
    ".achat",
    ".structured_predict",
];
/// Calls on a LangChain model that return another runnable of the same model.
pub const LC_CHAIN: [&str; 8] = [
    ".with_structured_output()",
    ".withStructuredOutput()",
    ".bind_tools()",
    ".bindTools()",
    ".with_retry()",
    ".withRetry()",
    ".with_config()",
    ".withConfig()",
];

fn hit(
    family: Family,
    library: &'static str,
    provider: Option<&'static str>,
    method: &str,
    class: &str,
    base: &str,
) -> Option<Hit> {
    Some(Hit {
        family,
        library,
        provider,
        method: method.trim_start_matches('.').to_string(),
        class: class.to_string(),
        base: base.to_string(),
    })
}

/// The last segment of a dotted path before its trailing `()`.
fn class_of(base: &str) -> &str {
    let b = base.strip_suffix("()").unwrap_or(base);
    b.rsplit('.').next().unwrap_or(b)
}

/// What the call at `path` is, if the catalog knows it.
pub fn classify(lang: Lang, path: &str) -> Option<Hit> {
    let path = &without_response_views(path);
    if lang.is_python() {
        python(path)
    } else {
        javascript(path)
    }
}

/// `x.with_raw_response.create` is `x.create` with the HTTP response kept: the same call.
fn without_response_views(path: &str) -> String {
    path.replace(".with_raw_response.", ".")
        .replace(".with_streaming_response.", ".")
}

/// Splits a resolved path at its last call: the base (up to and with `()`) and the method.
fn split(path: &str) -> Option<(String, &str)> {
    let i = path.rfind("()")?;
    let mut base = path[..i + 2].to_string();
    let method = &path[i + 2..];
    // A LangChain model's runnables are the model.
    while let Some(s) = LC_CHAIN.iter().find(|s| base.ends_with(*s)) {
        base.truncate(base.len() - s.len());
    }
    Some((base, method))
}

fn python(path: &str) -> Option<Hit> {
    // Module-level functions.
    match path {
        "litellm.completion" | "litellm.acompletion" => {
            return hit(Family::LiteLlm, "litellm", None, &path[8..], "", "litellm")
        }
        "ollama.chat" | "ollama.generate" | "ollama.embed" | "ollama.embeddings" => {
            return hit(
                Family::Ollama,
                "ollama",
                Some("ollama"),
                &path[7..],
                "",
                "ollama",
            )
        }
        // ai-bom: the module-level client of openai 1.x, and the 0.x API's classes.
        "openai.ChatCompletion.create"
        | "openai.ChatCompletion.acreate"
        | "openai.Completion.create"
        | "openai.Embedding.create" => {
            return hit(
                Family::OpenAi,
                "openai",
                Some("openai"),
                &path[7..],
                "",
                "openai",
            )
        }
        _ => {}
    }
    if let Some(m) = path.strip_prefix("openai") {
        if OPENAI_METHODS.contains(&m) {
            return hit(Family::OpenAi, "openai", Some("openai"), m, "", "openai");
        }
    }
    let (base, method) = split(path)?;
    let in_list = |list: &[&str]| list.contains(&method);
    match base.as_str() {
        "openai.OpenAI()" | "openai.AsyncOpenAI()" if in_list(&OPENAI_METHODS) => {
            return hit(Family::OpenAi, "openai", Some("openai"), method, "", &base)
        }
        "openai.AzureOpenAI()" | "openai.AsyncAzureOpenAI()" if in_list(&OPENAI_METHODS) => {
            return hit(
                Family::OpenAi,
                "openai",
                Some("azure_openai"),
                method,
                "",
                &base,
            )
        }
        "anthropic.Anthropic()" | "anthropic.AsyncAnthropic()"
            if in_list(&ANTHROPIC_PY_METHODS) =>
        {
            return hit(
                Family::Anthropic,
                "anthropic",
                Some("anthropic"),
                method,
                "",
                &base,
            )
        }
        "anthropic.AnthropicBedrock()" | "anthropic.AsyncAnthropicBedrock()"
            if in_list(&ANTHROPIC_PY_METHODS) =>
        {
            return hit(
                Family::Anthropic,
                "anthropic",
                Some("bedrock"),
                method,
                "",
                &base,
            )
        }
        "anthropic.AnthropicVertex()" | "anthropic.AsyncAnthropicVertex()"
            if in_list(&ANTHROPIC_PY_METHODS) =>
        {
            return hit(
                Family::Anthropic,
                "anthropic",
                Some("vertex"),
                method,
                "",
                &base,
            )
        }
        "bedrock-runtime()" if in_list(&BEDROCK_METHODS) => {
            return hit(Family::Bedrock, "boto3", Some("bedrock"), method, "", &base)
        }
        "google.genai.Client()" if in_list(&GENAI_PY_METHODS) => {
            return hit(
                Family::GoogleGenai,
                "google-genai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "vertexai.generative_models.GenerativeModel()"
        | "vertexai.preview.generative_models.GenerativeModel()"
            if method == ".generate_content" =>
        {
            return hit(
                Family::GenerativeModel,
                "vertexai",
                Some("vertex"),
                method,
                "",
                &base,
            )
        }
        "google.generativeai.GenerativeModel()" if method == ".generate_content" => {
            return hit(
                Family::GenerativeModel,
                "google-generativeai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "ollama.Client()" | "ollama.AsyncClient()" if in_list(&OLLAMA_METHODS) => {
            return hit(Family::Ollama, "ollama", Some("ollama"), method, "", &base)
        }
        _ => {}
    }
    let root = base.split('.').next().unwrap_or("");
    let class = class_of(&base);
    if root.starts_with("langchain")
        && (LC_CLASSES.contains(&class) || class == "init_chat_model")
        && in_list(&LC_PY_METHODS)
    {
        return hit(Family::LangChain, "langchain", None, method, class, &base);
    }
    if base.starts_with("llama_index.llms.") && in_list(&LLAMA_METHODS) {
        return hit(
            Family::LlamaIndex,
            "llama-index",
            None,
            method,
            class,
            &base,
        );
    }
    None
}

fn javascript(path: &str) -> Option<Hit> {
    match path {
        "ai.generateText" | "ai.generateObject" | "ai.streamText" | "ai.streamObject" => {
            return hit(Family::Vercel, "ai", None, &path[3..], "", "ai")
        }
        _ => {}
    }
    if let Some(cmd) = path.strip_prefix("@aws-sdk/client-bedrock-runtime.") {
        if BEDROCK_COMMANDS.contains(&cmd) {
            return hit(
                Family::BedrockCommand,
                "@aws-sdk/client-bedrock-runtime",
                Some("bedrock"),
                cmd,
                "",
                path,
            );
        }
    }
    for module in ["ollama", "ollama.default"] {
        if let Some(m) = path.strip_prefix(module) {
            if m == ".chat" || m == ".generate" {
                return hit(Family::Ollama, "ollama", Some("ollama"), m, "", module);
            }
        }
    }
    let (base, method) = split(path)?;
    let in_list = |list: &[&str]| list.contains(&method);
    match base.as_str() {
        "openai()" | "openai.default()" | "openai.OpenAI()" if in_list(&OPENAI_METHODS) => {
            return hit(Family::OpenAi, "openai", Some("openai"), method, "", &base)
        }
        "openai.AzureOpenAI()" if in_list(&OPENAI_METHODS) => {
            return hit(
                Family::OpenAi,
                "openai",
                Some("azure_openai"),
                method,
                "",
                &base,
            )
        }
        "@anthropic-ai/sdk()" | "@anthropic-ai/sdk.default()" | "@anthropic-ai/sdk.Anthropic()"
            if in_list(&ANTHROPIC_JS_METHODS) =>
        {
            return hit(
                Family::Anthropic,
                "@anthropic-ai/sdk",
                Some("anthropic"),
                method,
                "",
                &base,
            )
        }
        "@google/genai.GoogleGenAI()" if in_list(&GENAI_JS_METHODS) => {
            return hit(
                Family::GoogleGenai,
                "@google/genai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "ollama.Ollama()" if method == ".chat" || method == ".generate" => {
            return hit(Family::Ollama, "ollama", Some("ollama"), method, "", &base)
        }
        _ => {}
    }
    let class = class_of(&base);
    if base.starts_with("@langchain/") && LC_CLASSES.contains(&class) && in_list(&LC_JS_METHODS) {
        return hit(Family::LangChain, "@langchain", None, method, class, &base);
    }
    None
}

/// The provider a LangChain chat class talks to.
pub fn langchain_provider(class: &str) -> Option<&'static str> {
    Some(match class {
        "ChatOpenAI" => "openai",
        "AzureChatOpenAI" => "azure_openai",
        "ChatAnthropic" => "anthropic",
        "ChatBedrock" | "ChatBedrockConverse" => "bedrock",
        "ChatVertexAI" => "vertex",
        "ChatGoogleGenerativeAI" => "google",
        "ChatOllama" => "ollama",
        _ => return None,
    })
}

/// The provider a model id names by its prefix (`anthropic/…`, `openai:…`), or by its name.
pub fn provider_of_model(model: &str) -> Option<&'static str> {
    let lower = model.to_ascii_lowercase();
    let prefix = lower.split(['/', ':']).next().unwrap_or("");
    let by_prefix = match prefix {
        "openai" => Some("openai"),
        "azure" | "azure_openai" => Some("azure_openai"),
        "anthropic" => Some("anthropic"),
        "bedrock" | "bedrock_converse" => Some("bedrock"),
        "vertex_ai" | "vertex" | "google_vertexai" => Some("vertex"),
        "gemini" | "google" | "google_genai" => Some("google"),
        "ollama" | "ollama_chat" => Some("ollama"),
        _ => None,
    };
    if lower.contains('/') || (lower.contains(':') && by_prefix.is_some()) {
        if let Some(p) = by_prefix {
            return Some(p);
        }
    }
    match cledion_traces::provider_of(model) {
        Some("anthropic") => Some("anthropic"),
        Some("openai") => Some("openai"),
        Some("google") => Some("google"),
        _ => None,
    }
}

/// The provider an `@ai-sdk/*` package (or another provider package) serves.
pub fn vercel_provider(module: &str) -> Option<&'static str> {
    Some(match module {
        "@ai-sdk/openai" => "openai",
        "@ai-sdk/azure" => "azure_openai",
        "@ai-sdk/anthropic" => "anthropic",
        "@ai-sdk/amazon-bedrock" => "bedrock",
        "@ai-sdk/google" => "google",
        "@ai-sdk/google-vertex" => "vertex",
        "ollama-ai-provider" | "ollama-ai-provider-v2" => "ollama",
        _ => return None,
    })
}

/// The provider a `llama_index.llms.<module>` class talks to.
pub fn llama_provider(base: &str) -> String {
    let module = base
        .strip_prefix("llama_index.llms.")
        .and_then(|r| r.split('.').next())
        .unwrap_or("");
    match module {
        "openai" => "openai",
        "azure_openai" => "azure_openai",
        "anthropic" => "anthropic",
        "bedrock" | "bedrock_converse" => "bedrock",
        "vertex" => "vertex",
        "gemini" | "google_genai" => "google",
        "ollama" => "ollama",
        _ => "unknown",
    }
    .to_string()
}

/// `module` is `name`, or a module inside it (`name.x` in Python, `name/x` in JavaScript).
fn module_of(lang: Lang, module: &str, name: &str) -> bool {
    let sep = if lang.is_python() { '.' } else { '/' };
    module == name
        || module
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(sep))
}

/// Python modules that make a lead, with the library they are and whether the catalog prices it.
const PY_LEADS: [(&str, &str, bool); 21] = [
    ("openai", "openai", true),
    ("anthropic", "anthropic", true),
    ("litellm", "litellm", true),
    ("ollama", "ollama", true),
    ("google.genai", "google-genai", true),
    ("google.generativeai", "google-generativeai", true),
    ("vertexai", "vertexai", true),
    ("boto3", "boto3", true),
    ("langchain_openai", "langchain", true),
    ("langchain_anthropic", "langchain", true),
    ("langchain_aws", "langchain", true),
    ("langchain_google_vertexai", "langchain", true),
    ("langchain_google_genai", "langchain", true),
    ("langchain_ollama", "langchain", true),
    ("langchain.chat_models", "langchain", true),
    ("mistralai", "mistralai", false),
    ("cohere", "cohere", false),
    ("groq", "groq", false),
    ("together", "together", false),
    ("huggingface_hub", "huggingface_hub", false),
    ("replicate", "replicate", false),
];

/// JavaScript packages that make a lead.
const JS_LEADS: [(&str, &str, bool); 18] = [
    ("openai", "openai", true),
    ("@anthropic-ai/sdk", "@anthropic-ai/sdk", true),
    ("ai", "ai", true),
    ("@google/genai", "@google/genai", true),
    (
        "@aws-sdk/client-bedrock-runtime",
        "@aws-sdk/client-bedrock-runtime",
        true,
    ),
    ("ollama", "ollama", true),
    ("@langchain/openai", "@langchain", true),
    ("@langchain/anthropic", "@langchain", true),
    ("@langchain/aws", "@langchain", true),
    ("@langchain/google-vertexai", "@langchain", true),
    ("@langchain/google-genai", "@langchain", true),
    ("@langchain/ollama", "@langchain", true),
    ("@mistralai/mistralai", "@mistralai/mistralai", false),
    ("cohere-ai", "cohere-ai", false),
    ("groq-sdk", "groq-sdk", false),
    ("together-ai", "together-ai", false),
    ("@huggingface/inference", "@huggingface/inference", false),
    ("replicate", "replicate", false),
];

/// The library an imported module belongs to, and whether the catalog prices it: a lead. boto3
/// is one only in a file that names Bedrock, which the caller checks.
pub fn lead_library(lang: Lang, module: &str) -> Option<(&'static str, bool)> {
    if lang.is_python() {
        // `llama_index.llms.<provider>`, not the rest of LlamaIndex.
        if module.starts_with("llama_index.llms.") && module.len() > "llama_index.llms.".len() {
            return Some(("llama-index", true));
        }
        return PY_LEADS
            .iter()
            .find(|(name, _, _)| module_of(lang, module, name))
            .map(|(_, library, priced)| (*library, *priced));
    }
    if module.starts_with("@ai-sdk/") && module.len() > "@ai-sdk/".len() {
        return Some(("ai", true));
    }
    JS_LEADS
        .iter()
        .find(|(name, _, _)| module_of(lang, module, name))
        .map(|(_, library, priced)| (*library, *priced))
}

/// Provider addresses: every part must be in the address's host (with its port). The library is
/// the one the lead tables
/// use, for Python then JavaScript, and whether the catalog prices it.
const URL_LEADS: [(&[&str], &str, &str, bool); 15] = [
    (&["api.openai.com"], "openai", "openai", true),
    (&[".openai.azure.com"], "openai", "openai", true),
    (
        &["api.anthropic.com"],
        "anthropic",
        "@anthropic-ai/sdk",
        true,
    ),
    (
        &["generativelanguage.googleapis.com"],
        "google-genai",
        "@google/genai",
        true,
    ),
    (
        &["aiplatform.googleapis.com"],
        "vertexai",
        "@google/genai",
        true,
    ),
    (
        &["bedrock-runtime.", ".amazonaws.com"],
        "boto3",
        "@aws-sdk/client-bedrock-runtime",
        true,
    ),
    (&[":11434"], "ollama", "ollama", true),
    (
        &["api.mistral.ai"],
        "mistralai",
        "@mistralai/mistralai",
        false,
    ),
    (&["api.cohere.com"], "cohere", "cohere-ai", false),
    (&["api.cohere.ai"], "cohere", "cohere-ai", false),
    (&["api.groq.com"], "groq", "groq-sdk", false),
    (&["api.together.xyz"], "together", "together-ai", false),
    (
        &["api-inference.huggingface.co"],
        "huggingface_hub",
        "@huggingface/inference",
        false,
    ),
    (
        &["router.huggingface.co"],
        "huggingface_hub",
        "@huggingface/inference",
        false,
    ),
    (&["api.replicate.com"], "replicate", "replicate", false),
];

/// The library a string literal holding a provider's address belongs to, and whether the
/// catalog prices it: the first row of the table whose parts are all in the lowercased host.
pub fn url_library(lang: Lang, text: &str) -> Option<(&'static str, bool)> {
    let host = url_host(&text.to_ascii_lowercase());
    URL_LEADS
        .iter()
        .find(|(parts, _, _, _)| parts.iter().all(|p| host.contains(p)))
        .map(|(_, py, js, priced)| (if lang.is_python() { *py } else { *js }, *priced))
}

/// The host and port of an address (`scheme://user@host:port/path`), or of a bare host at the
/// start of the text (`host:port/path`); never its path, query or anything after it.
fn url_host(text: &str) -> String {
    let rest = match text.find("://") {
        Some(at) => &text[at + 3..],
        None => text.trim_start(),
    };
    let end = rest
        .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_string()
}

/// How the scan reads a library's calls, by the catalog's library name: for an `--add` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibraryRead {
    pub family: Family,
    /// The catalog's name for the library.
    pub library: &'static str,
    /// The provider the catalog gives the library's own client; none where it depends on the
    /// model or the class, which the site then works out as for a call the catalog knows.
    pub provider: Option<&'static str>,
}

/// How the scan reads a library's calls, by the catalog's library name: for an `--add` entry.
pub fn library_read(library: &str) -> Option<LibraryRead> {
    let (family, library, provider) = match library {
        "openai" => (Family::OpenAi, "openai", Some("openai")),
        "anthropic" => (Family::Anthropic, "anthropic", Some("anthropic")),
        "@anthropic-ai/sdk" => (Family::Anthropic, "@anthropic-ai/sdk", Some("anthropic")),
        "boto3" => (Family::Bedrock, "boto3", Some("bedrock")),
        "@aws-sdk/client-bedrock-runtime" => (
            Family::BedrockCommand,
            "@aws-sdk/client-bedrock-runtime",
            Some("bedrock"),
        ),
        "google-genai" => (Family::GoogleGenai, "google-genai", Some("google")),
        "@google/genai" => (Family::GoogleGenai, "@google/genai", Some("google")),
        "vertexai" => (Family::GenerativeModel, "vertexai", Some("vertex")),
        "google-generativeai" => (
            Family::GenerativeModel,
            "google-generativeai",
            Some("google"),
        ),
        "ollama" => (Family::Ollama, "ollama", Some("ollama")),
        "litellm" => (Family::LiteLlm, "litellm", None),
        "langchain" => (Family::LangChain, "langchain", None),
        "@langchain" => (Family::LangChain, "@langchain", None),
        "llama-index" => (Family::LlamaIndex, "llama-index", None),
        "ai" => (Family::Vercel, "ai", None),
        _ => return None,
    };
    Some(LibraryRead {
        family,
        library,
        provider,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_method_is_known_by_its_base_and_method() {
        let h = classify(Lang::Python, "openai.OpenAI().chat.completions.create").unwrap();
        assert_eq!(
            (h.family, h.method.as_str()),
            (Family::OpenAi, "chat.completions.create")
        );
        let h = classify(Lang::Python, "openai.AzureOpenAI().embeddings.create").unwrap();
        assert_eq!(h.provider, Some("azure_openai"));
        assert!(classify(
            Lang::Python,
            "openai.OpenAI().chat.completions.create().model_dump"
        )
        .is_none());
        assert!(classify(Lang::Python, "openai.OpenAI().models.list").is_none());
        let h = classify(
            Lang::Python,
            "langchain_openai.ChatOpenAI().with_structured_output().invoke",
        )
        .unwrap();
        assert_eq!(
            (h.family, h.class.as_str()),
            (Family::LangChain, "ChatOpenAI")
        );
        assert_eq!(h.base, "langchain_openai.ChatOpenAI()");
        let h = classify(
            Lang::TypeScript,
            "@aws-sdk/client-bedrock-runtime.ConverseCommand",
        )
        .unwrap();
        assert_eq!(h.family, Family::BedrockCommand);
        assert!(classify(Lang::TypeScript, "ai.generateText").is_some());
        assert!(classify(Lang::Python, "ai.generateText").is_none());
        assert!(classify(Lang::TypeScript, "ollama.default.chat").is_some());
    }

    #[test]
    fn an_entrys_library_is_read_as_the_catalog_reads_its_client() {
        let clients = [
            (
                Lang::Python,
                "openai",
                "openai.OpenAI().chat.completions.create",
            ),
            (
                Lang::Python,
                "anthropic",
                "anthropic.Anthropic().messages.create",
            ),
            (
                Lang::TypeScript,
                "@anthropic-ai/sdk",
                "@anthropic-ai/sdk().messages.create",
            ),
            (Lang::Python, "boto3", "bedrock-runtime().converse"),
            (
                Lang::TypeScript,
                "@aws-sdk/client-bedrock-runtime",
                "@aws-sdk/client-bedrock-runtime.ConverseCommand",
            ),
            (
                Lang::Python,
                "google-genai",
                "google.genai.Client().models.generate_content",
            ),
            (
                Lang::TypeScript,
                "@google/genai",
                "@google/genai.GoogleGenAI().models.generateContent",
            ),
            (
                Lang::Python,
                "vertexai",
                "vertexai.generative_models.GenerativeModel().generate_content",
            ),
            (
                Lang::Python,
                "google-generativeai",
                "google.generativeai.GenerativeModel().generate_content",
            ),
            (Lang::Python, "ollama", "ollama.chat"),
            (Lang::Python, "litellm", "litellm.completion"),
            (
                Lang::Python,
                "langchain",
                "langchain_openai.ChatOpenAI().invoke",
            ),
            (
                Lang::TypeScript,
                "@langchain",
                "@langchain/openai.ChatOpenAI().invoke",
            ),
            (
                Lang::Python,
                "llama-index",
                "llama_index.llms.openai.OpenAI().complete",
            ),
            (Lang::TypeScript, "ai", "ai.generateText"),
        ];
        for (lang, library, path) in clients {
            let read = library_read(library).unwrap();
            let hit = classify(lang, path).unwrap();
            assert_eq!(
                (read.family, read.library, read.provider),
                (hit.family, hit.library, hit.provider),
                "{library}"
            );
        }
        assert!(library_read("groq").is_none());
    }

    #[test]
    fn providers_by_model_prefix() {
        assert_eq!(provider_of_model("anthropic/claude-x"), Some("anthropic"));
        assert_eq!(
            provider_of_model("bedrock/anthropic.claude"),
            Some("bedrock")
        );
        assert_eq!(provider_of_model("openai:gpt-x"), Some("openai"));
        assert_eq!(provider_of_model("gpt-x"), Some("openai"));
        assert_eq!(provider_of_model("qwen3.5:4b"), None);
    }

    #[test]
    fn a_call_on_an_unfollowed_object_is_read_by_the_library_the_file_imports() {
        let anthropic = |m: &str| m == "anthropic";
        let none = |_: &str| false;
        let p = imported_client(Lang::Python, "client.beta.messages.create", &anthropic).unwrap();
        assert_eq!(p, "anthropic.Anthropic().beta.messages.create");
        assert_eq!(
            classify(Lang::Python, &p).unwrap().family,
            Family::Anthropic
        );
        assert_eq!(
            imported_client(Lang::Python, "self.client.messages.create", &anthropic).as_deref(),
            Some("anthropic.Anthropic().messages.create")
        );
        assert!(imported_client(Lang::Python, "client.messages.create", &none).is_none());
        assert!(
            imported_client(Lang::Python, "client.chat.completions.create", &anthropic).is_none()
        );
        assert!(imported_client(Lang::Python, ".messages.create", &anthropic).is_none());
        assert_eq!(
            classify(
                Lang::Python,
                "anthropic.Anthropic().beta.messages.with_raw_response.create"
            )
            .unwrap()
            .method,
            "beta.messages.create"
        );
        let openai = |m: &str| m == "openai";
        assert_eq!(
            imported_client(Lang::TypeScript, "this.ai.chat.completions.create", &openai)
                .as_deref(),
            Some("openai().chat.completions.create")
        );
    }
}
