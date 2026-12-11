//! The libraries the scan knows, and the calls of each that reach a model (the scan's table,
//! with the names and import paths of Trusera's `ai-bom` that fit it: see `kit/NOTICE`).
//!
//! A call is known by its resolved path: the import it starts from, then the attributes and
//! calls after it. `openai.OpenAI().chat.completions.create` is a method of a client the code
//! built with `OpenAI()`; `litellm.completion` is a module's function.
//!
//! The SDKs and versions each list was read from are named beside it. On 9 Dec 2026 the lists
//! were compared with the installed packages, on a test machine apart from the kit (each
//! resource walked from a constructed client, or its service model or exports read): PyPI openai
//! 3.66.0, anthropic 2.18.0, mistralai 3.11.0, groq 1.7.0, google-genai 3.8.0,
//! google-generativeai 0.8.6, google-cloud-aiplatform 2.11.0, litellm 1.113.0, langchain-core
//! 1.9.2, langchain 1.5.3, langgraph 1.3.0 and the LangChain partner packages, llama-index-core
//! 0.14.26, ollama 0.6.5, botocore 1.44.21, claude-agent-sdk 0.2.190 and claude-code-sdk 0.0.25;
//! npm openai 7.71.0, @anthropic-ai/sdk 1.18.0 and its bedrock, vertex and foundry SDKs,
//! @mistralai/mistralai 4.1.0, groq-sdk 1.6.0, @google/genai 3.8.0, @google/generative-ai
//! 0.24.1, @langchain/core 1.5.3, langchain 1.6.11, @langchain/langgraph 1.7.7, ollama 0.6.4,
//! ai 7.1.3, @anthropic-ai/claude-agent-sdk 0.3.337 and the @aws-sdk 3.1187.0 clients; older
//! majors were read for the names kept for old code. The tests' completeness test holds each
//! list's set: a list that gains or loses a name fails it until the set is read again.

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

/// The OpenAI client's methods that run a model, Python and Node (openai 3.66, openai-node 7.71):
/// chat, responses, completions, embeddings, the Assistants runs, audio, images, moderation,
/// realtime and live sessions, batches, videos, decisions and hosted agents' sessions. Read from
/// the installed packages on 9 Dec 2026; `beta.chat.completions.*` exists in openai-node 4.x
/// only, kept for old code. One list for both languages: a name of one is never a call of the
/// other's client.
const OPENAI_METHODS: &[&str] = &[
    ".realtime.connect",
    ".beta.realtime.connect",
    ".realtime.translations.connect",
    ".realtime.calls.create",
    ".realtime.calls.accept",
    ".live.connect",
    ".live.create",
    ".live.sessions.accept",
    ".live.sessions.fork",
    ".live.forks.connect",
    ".batches.create",
    ".videos.create",
    ".videos.create_and_poll",
    ".videos.remix",
    ".videos.edit",
    ".videos.extend",
    ".decisions.create",
    ".beta.agents.sessions.create",
    ".beta.agents.sessions.events.create",
    ".beta.agents.sessions.stream",
    ".beta.agents.automations.invocations.create",
    ".chat.completions.create",
    ".chat.completions.parse",
    ".chat.completions.stream",
    ".chat.completions.runTools",
    ".beta.chat.completions.parse",
    ".beta.chat.completions.stream",
    ".beta.chat.completions.runTools",
    ".responses.create",
    ".responses.parse",
    ".responses.stream",
    ".responses.connect",
    ".responses.compact",
    ".beta.responses.create",
    ".beta.responses.connect",
    ".beta.responses.compact",
    ".completions.create",
    ".embeddings.create",
    ".beta.threads.runs.create",
    ".beta.threads.runs.create_and_poll",
    ".beta.threads.runs.create_and_stream",
    ".beta.threads.runs.stream",
    ".beta.threads.runs.submit_tool_outputs",
    ".beta.threads.runs.submit_tool_outputs_and_poll",
    ".beta.threads.runs.submit_tool_outputs_stream",
    ".beta.threads.runs.createAndPoll",
    ".beta.threads.runs.createAndStream",
    ".beta.threads.runs.submitToolOutputs",
    ".beta.threads.runs.submitToolOutputsAndPoll",
    ".beta.threads.runs.submitToolOutputsStream",
    ".beta.threads.create_and_run",
    ".beta.threads.create_and_run_poll",
    ".beta.threads.create_and_run_stream",
    ".beta.threads.createAndRun",
    ".beta.threads.createAndRunPoll",
    ".beta.threads.createAndRunStream",
    ".audio.transcriptions.create",
    ".audio.translations.create",
    ".audio.speech.create",
    ".images.generate",
    ".images.edit",
    ".images.create_variation",
    ".images.createVariation",
    ".moderations.create",
];
/// The Anthropic client's methods that run a model (anthropic 2.18, read from the installed
/// package on 9 Dec 2026): messages, the tool runner, batches, and Managed Agents' hosted turns
/// (a session's events, a session started with events, its tool runner, dreams and deployments).
/// `beta.prompt_caching.messages.*` exists in anthropic 0.34 only, kept for old code.
const ANTHROPIC_PY_METHODS: &[&str] = &[
    ".messages.create",
    ".messages.stream",
    ".messages.parse",
    ".messages.batches.create",
    ".beta.messages.create",
    ".beta.messages.stream",
    ".beta.messages.parse",
    ".beta.messages.tool_runner",
    ".beta.messages.batches.create",
    ".beta.sessions.events.send",
    ".beta.sessions.create",
    ".beta.sessions.events.tool_runner",
    ".beta.dreams.create",
    ".beta.deployments.run",
    ".beta.prompt_caching.messages.create",
    ".beta.prompt_caching.messages.stream",
];
/// The same for `@anthropic-ai/sdk` 1.18.
const ANTHROPIC_JS_METHODS: &[&str] = &[
    ".messages.create",
    ".messages.stream",
    ".messages.parse",
    ".messages.batches.create",
    ".beta.messages.create",
    ".beta.messages.stream",
    ".beta.messages.parse",
    ".beta.messages.toolRunner",
    ".beta.messages.batches.create",
    ".beta.sessions.events.send",
    ".beta.sessions.create",
    ".beta.sessions.events.toolRunner",
    ".beta.dreams.create",
    ".beta.deployments.run",
];
/// The legacy Text Completions call (anthropic 0.x, `@anthropic-ai/sdk` 0.x), read on a client
/// the scan follows only: a call on an unfollowed object ending in `.completions.create` is as
/// likely an OpenAI chat call.
const ANTHROPIC_LEGACY: &[&str] = &[".completions.create"];
/// A message thread's methods, on the object `client.beta.messages.thread(...)` returns.
const ANTHROPIC_THREAD_METHODS: &[&str] =
    &[".send", ".parse", ".stream", ".tool_runner", ".toolRunner"];

/// The provider an Anthropic Python client class talks to, by its resolved path with `()`.
fn anthropic_py_provider(base: &str) -> Option<&'static str> {
    let class = base.strip_prefix("anthropic.")?.strip_suffix("()")?;
    Some(match class.strip_prefix("Async").unwrap_or(class) {
        "Anthropic" | "Client" => "anthropic",
        "AnthropicBedrock" | "AnthropicBedrockMantle" => "bedrock",
        "AnthropicVertex" | "AnthropicGoogleCloud" => "vertex",
        "AnthropicFoundry" => "foundry",
        "AnthropicAWS" => "aws",
        _ => return None,
    })
}

/// The provider an Anthropic Node client talks to, by its resolved path with `()`: the SDK's own,
/// and those of `@anthropic-ai/bedrock-sdk`, `vertex-sdk` and `foundry-sdk`.
fn anthropic_js_provider(base: &str) -> Option<&'static str> {
    let b = base.strip_suffix("()")?;
    let b = b.strip_suffix(".default").unwrap_or(b);
    Some(match b {
        "@anthropic-ai/sdk" | "@anthropic-ai/sdk.Anthropic" => "anthropic",
        "@anthropic-ai/bedrock-sdk"
        | "@anthropic-ai/bedrock-sdk.AnthropicBedrock"
        | "@anthropic-ai/bedrock-sdk.AnthropicBedrockMantle" => "bedrock",
        "@anthropic-ai/vertex-sdk" | "@anthropic-ai/vertex-sdk.AnthropicVertex" => "vertex",
        "@anthropic-ai/foundry-sdk" | "@anthropic-ai/foundry-sdk.AnthropicFoundry" => "foundry",
        _ => return None,
    })
}
/// Mistral's client (`Mistral()`, mistralai 3.11 and `@mistralai/mistralai` 4.1): chat, FIM,
/// agents, conversations, embeddings, OCR, moderation and transcription. Not priced.
const MISTRAL_METHODS: &[&str] = &[
    ".chat.complete",
    ".chat.complete_async",
    ".chat.stream",
    ".chat.stream_async",
    ".chat.parse",
    ".chat.parse_async",
    ".chat.parse_stream",
    ".chat.parse_stream_async",
    ".fim.complete",
    ".fim.complete_async",
    ".fim.stream",
    ".fim.stream_async",
    ".agents.complete",
    ".agents.complete_async",
    ".agents.stream",
    ".agents.stream_async",
    ".beta.conversations.start",
    ".beta.conversations.start_stream",
    ".beta.conversations.append",
    ".beta.conversations.append_stream",
    ".beta.conversations.startStream",
    ".beta.conversations.appendStream",
    ".embeddings.create",
    ".embeddings.create_async",
    ".ocr.process",
    ".ocr.process_async",
    ".classifiers.moderate",
    ".classifiers.moderate_chat",
    ".classifiers.moderateChat",
    ".audio.transcriptions.complete",
    ".audio.transcriptions.stream",
    // The completeness check's additions.
    ".beta.conversations.start_async",
    ".beta.conversations.start_stream_async",
    ".beta.conversations.append_async",
    ".beta.conversations.append_stream_async",
    ".beta.conversations.restart",
    ".beta.conversations.restart_async",
    ".beta.conversations.restart_stream",
    ".beta.conversations.restart_stream_async",
    ".beta.conversations.restartStream",
    ".classifiers.moderate_async",
    ".classifiers.moderate_chat_async",
    ".classifiers.classify",
    ".classifiers.classify_async",
    ".classifiers.classify_chat",
    ".classifiers.classify_chat_async",
    ".classifiers.classifyChat",
    ".audio.transcriptions.complete_async",
    ".audio.transcriptions.stream_async",
    ".batch.jobs.create",
    ".batch.jobs.create_async",
    // Read from the installed packages on 9 Dec 2026.
    ".responses.create",
    ".responses.create_async",
    ".audio.speech.complete",
    ".audio.speech.complete_async",
    ".beta.conversations.run_async",
    ".beta.conversations.run_stream_async",
    ".audio.sessions.create",
    ".audio.sessions.create_async",
    ".audio.sessions.init",
    ".chat.parseStream",
];
/// Groq's client (groq 1.7, `groq-sdk` 1.6): chat, embeddings, audio and batches. Not priced.
const GROQ_METHODS: &[&str] = &[
    ".chat.completions.create",
    ".batches.create",
    ".embeddings.create",
    ".audio.transcriptions.create",
    ".audio.translations.create",
    ".audio.speech.create",
];

/// boto3's `bedrock-runtime` client (botocore 1.44.21, its service model read on 9 Dec 2026):
/// invokes, Converse, Nova Sonic's bidirectional stream, and the async invoke that makes a video.
const BEDROCK_METHODS: [&str; 6] = [
    ".invoke_model",
    ".invoke_model_with_response_stream",
    ".invoke_model_with_bidirectional_stream",
    ".converse",
    ".converse_stream",
    ".start_async_invoke",
];
/// boto3's `sagemaker-runtime` client: a call of an endpoint, whatever model it serves. Not
/// priced: its cost is the endpoint's, not tokens.
const SAGEMAKER_METHODS: &[&str] = &[
    ".invoke_endpoint",
    ".invoke_endpoint_async",
    ".invoke_endpoint_with_response_stream",
];
/// boto3's `bedrock-agentcore` client: a hosted agent runtime's turn. Not priced.
const AGENTCORE_METHODS: &[&str] = &[".invoke_agent_runtime"];
/// `@aws-sdk/client-sagemaker-runtime` 3.1187's commands. Not priced.
const SAGEMAKER_COMMANDS: &[&str] = &[
    "InvokeEndpointCommand",
    "InvokeEndpointAsyncCommand",
    "InvokeEndpointWithResponseStreamCommand",
];
/// `@aws-sdk/client-bedrock-agentcore` 3.1187's command. Not priced.
const AGENTCORE_COMMANDS: &[&str] = &["InvokeAgentRuntimeCommand"];
/// The AWS SDK for Node's aggregated clients (`new BedrockRuntime().converse(...)`), whose
/// methods send the same commands.
const BEDROCK_RUNTIME_JS_METHODS: &[&str] = &[
    ".converse",
    ".converseStream",
    ".invokeModel",
    ".invokeModelWithResponseStream",
    ".invokeModelWithBidirectionalStream",
    ".startAsyncInvoke",
];
const BEDROCK_AGENT_JS_METHODS: &[&str] = &[
    ".invokeAgent",
    ".invokeInlineAgent",
    ".retrieveAndGenerate",
    ".retrieveAndGenerateStream",
    ".invokeFlow",
    ".rerank",
    ".optimizePrompt",
    ".agenticRetrieveStream",
    ".generateQuery",
    ".startFlowExecution",
];
const SAGEMAKER_JS_METHODS: &[&str] = &[
    ".invokeEndpoint",
    ".invokeEndpointAsync",
    ".invokeEndpointWithResponseStream",
];
/// `@aws-sdk/client-bedrock-runtime` 3.1187's commands: the same, and Nova Sonic's bidirectional
/// stream.
const BEDROCK_COMMANDS: [&str; 6] = [
    "InvokeModelCommand",
    "InvokeModelWithResponseStreamCommand",
    "ConverseCommand",
    "ConverseStreamCommand",
    "InvokeModelWithBidirectionalStreamCommand",
    "StartAsyncInvokeCommand",
];
/// boto3's `bedrock-agent-runtime` client: hosted agent and knowledge-base turns, reranking and
/// prompt rewrites. Not priced.
const BEDROCK_AGENT_METHODS: &[&str] = &[
    ".invoke_agent",
    ".invoke_inline_agent",
    ".retrieve_and_generate",
    ".retrieve_and_generate_stream",
    ".invoke_flow",
    ".rerank",
    ".optimize_prompt",
    ".agentic_retrieve_stream",
    ".generate_query",
    ".start_flow_execution",
];
/// `@aws-sdk/client-bedrock-agent-runtime`'s commands, the same calls for Node. Not priced.
const BEDROCK_AGENT_COMMANDS: &[&str] = &[
    "InvokeAgentCommand",
    "InvokeInlineAgentCommand",
    "RetrieveAndGenerateCommand",
    "RetrieveAndGenerateStreamCommand",
    "InvokeFlowCommand",
    "RerankCommand",
    "OptimizePromptCommand",
    "AgenticRetrieveStreamCommand",
    "GenerateQueryCommand",
    "StartFlowExecutionCommand",
];
/// google-genai 3.8's client: content, embeddings, images, video, live sessions and batches.
const GENAI_PY_METHODS: &[&str] = &[
    ".models.generate_content",
    ".models.generate_content_stream",
    ".models.embed_content",
    ".models.generate_images",
    ".models.generate_videos",
    ".models.edit_image",
    ".models.upscale_image",
    ".models.recontext_image",
    ".models.segment_image",
    ".aio.models.generate_content",
    ".aio.models.generate_content_stream",
    ".aio.models.embed_content",
    ".aio.models.generate_images",
    ".aio.models.generate_videos",
    ".aio.models.edit_image",
    ".aio.models.upscale_image",
    ".aio.models.recontext_image",
    ".aio.models.segment_image",
    ".aio.live.connect",
    ".aio.live.music.connect",
    ".batches.create",
    ".batches.create_embeddings",
    ".aio.batches.create",
    ".aio.batches.create_embeddings",
    ".interactions.create",
    ".aio.interactions.create",
    ".aio.interactions.connect",
    ".decisions.create",
    ".aio.decisions.create",
    ".triggers.run",
];
/// `@google/genai` 3.8's client.
const GENAI_JS_METHODS: &[&str] = &[
    ".models.generateContent",
    ".models.generateContentStream",
    ".models.generateContentWithContinuation",
    ".models.generateContentStreamWithContinuation",
    ".models.embedContent",
    ".models.generateImages",
    ".models.generateVideos",
    ".models.editImage",
    ".models.upscaleImage",
    ".models.recontextImage",
    ".models.segmentImage",
    ".live.connect",
    ".live.music.connect",
    ".batches.create",
    ".batches.createEmbeddings",
    ".interactions.create",
    ".interactions.connect",
    ".decisions.create",
    ".triggers.run",
];
/// `@google/generative-ai` 0.24's model, from `getGenerativeModel({ model })`.
const GEMINI_JS_METHODS: &[&str] = &[
    ".generateContent",
    ".generateContentStream",
    ".embedContent",
    ".batchEmbedContents",
];
/// A google-genai chat's methods, on the object `chats.create(model=...)` returns.
const GENAI_CHAT_METHODS: &[&str] = &[
    ".send_message",
    ".send_message_stream",
    ".sendMessage",
    ".sendMessageStream",
];
/// ollama's client and module (Python 0.6.5, Node 0.6.4).
const OLLAMA_METHODS: &[&str] = &[".chat", ".generate", ".embed", ".embeddings", ".systemone"];
/// Vertex AI's language and vision models (google-cloud-aiplatform 2.11), by the base the
/// model's `from_pretrained` (or a chat started on it) resolves to, and their methods.
const VERTEX_MODELS: &[(&str, &[&str])] = &[
    (
        "vertexai.language_models.TextGenerationModel.from_pretrained()",
        VERTEX_PREDICT,
    ),
    (
        "vertexai.language_models.CodeGenerationModel.from_pretrained()",
        VERTEX_PREDICT,
    ),
    (
        "vertexai.language_models.ChatModel.from_pretrained().start_chat()",
        VERTEX_CHAT,
    ),
    (
        "vertexai.language_models.CodeChatModel.from_pretrained().start_chat()",
        VERTEX_CHAT,
    ),
    (
        "vertexai.language_models.TextEmbeddingModel.from_pretrained()",
        &[".get_embeddings", ".get_embeddings_async"],
    ),
    (
        "vertexai.preview.vision_models.ImageGenerationModel.from_pretrained()",
        &[".generate_images", ".edit_image", ".upscale_image"],
    ),
    (
        "vertexai.vision_models.MultiModalEmbeddingModel.from_pretrained()",
        &[".get_embeddings"],
    ),
    (
        "vertexai.vision_models.ImageCaptioningModel.from_pretrained()",
        &[".get_captions"],
    ),
    (
        "vertexai.vision_models.ImageQnAModel.from_pretrained()",
        &[".ask_question"],
    ),
];
const VERTEX_PREDICT: &[&str] = &[
    ".predict",
    ".predict_async",
    ".predict_streaming",
    ".predict_streaming_async",
];
const VERTEX_CHAT: &[&str] = &[
    ".send_message",
    ".send_message_async",
    ".send_message_streaming",
    ".send_message_streaming_async",
];
/// `google.cloud.aiplatform.Endpoint()`'s calls of a deployed model.
const AIPLATFORM_ENDPOINT_METHODS: &[&str] = &[
    ".predict",
    ".predict_async",
    ".raw_predict",
    ".stream_raw_predict",
    ".direct_predict",
    ".direct_predict_async",
    ".direct_raw_predict",
    ".direct_raw_predict_async",
    ".stream_direct_predict",
    ".stream_direct_raw_predict",
    ".invoke",
];
/// `aiplatform_v1` (and `v1beta1`) `PredictionServiceClient()`'s calls; Node's in camelCase.
const PREDICTION_PY_METHODS: &[&str] = &[
    ".generate_content",
    ".stream_generate_content",
    ".predict",
    ".raw_predict",
    ".stream_raw_predict",
    ".direct_predict",
    ".direct_raw_predict",
    ".stream_direct_predict",
    ".stream_direct_raw_predict",
    ".server_streaming_predict",
    ".streaming_predict",
    ".streaming_raw_predict",
    ".embed_content",
];
const PREDICTION_JS_METHODS: &[&str] = &[
    ".generateContent",
    ".streamGenerateContent",
    ".predict",
    ".rawPredict",
    ".streamRawPredict",
    ".directPredict",
    ".directRawPredict",
    ".streamDirectPredict",
    ".streamDirectRawPredict",
    ".serverStreamingPredict",
    ".streamingPredict",
    ".streamingRawPredict",
    ".embedContent",
    ".explain",
];
/// A LangChain model's methods that run it (langchain-core 1.9.2, read from the installed
/// package on 9 Dec 2026), its embeddings' included. The `predict*` methods exist in
/// langchain-core 0.3 only, kept for old code.
const LC_PY_METHODS: &[&str] = &[
    ".invoke",
    ".ainvoke",
    ".batch",
    ".abatch",
    ".batch_as_completed",
    ".abatch_as_completed",
    ".stream",
    ".astream",
    ".stream_events",
    ".astream_events",
    ".transform",
    ".atransform",
    ".generate",
    ".agenerate",
    ".embed_documents",
    ".embed_query",
    ".aembed_documents",
    ".aembed_query",
    ".generate_prompt",
    ".agenerate_prompt",
    ".astream_log",
    ".predict",
    ".apredict",
    ".predict_messages",
    ".apredict_messages",
];
/// The same for `@langchain/core` 1.5.3. `predict` and `predictMessages` exist in
/// `@langchain/core` 0.3 only, kept for old code.
const LC_JS_METHODS: &[&str] = &[
    ".invoke",
    ".batch",
    ".stream",
    ".streamV2",
    ".streamEvents",
    ".streamLog",
    ".transform",
    ".generate",
    ".generatePrompt",
    ".predict",
    ".predictMessages",
    ".embedDocuments",
    ".embedQuery",
];
/// The chat, text, embedding and rerank classes of LangChain's provider packages (Python and
/// Node; read from the installed partner packages on 9 Dec 2026).
pub const LC_CLASSES: &[&str] = &[
    "ChatOpenAI",
    "AzureChatOpenAI",
    "ChatAnthropic",
    "ChatBedrock",
    "ChatBedrockConverse",
    "ChatVertexAI",
    "ChatGoogleGenerativeAI",
    "ChatOllama",
    "ChatGroq",
    "ChatMistralAI",
    "ChatCohere",
    "ChatFireworks",
    "ChatTogether",
    "ChatXAI",
    "ChatDeepSeek",
    "OpenAIEmbeddings",
    "AzureOpenAIEmbeddings",
    "BedrockEmbeddings",
    "VertexAIEmbeddings",
    "GoogleGenerativeAIEmbeddings",
    "OllamaEmbeddings",
    "MistralAIEmbeddings",
    "CohereEmbeddings",
    // Text (not chat) models, and more embeddings.
    "OpenAI",
    "AzureOpenAI",
    "AnthropicLLM",
    "BedrockLLM",
    "VertexAI",
    "GoogleGenerativeAI",
    "OllamaLLM",
    "Ollama",
    "Fireworks",
    "Together",
    "FireworksEmbeddings",
    "TogetherEmbeddings",
    // `langchain_aws`, `langchain_azure_ai`, `langchain_cerebras`, `langchain_cohere` and
    // `langchain_fireworks`.
    "ChatAnthropicBedrock",
    "ChatAnthropicMantle",
    "ChatOpenAIMantle",
    "ChatBedrockNovaSonic",
    "SagemakerEndpoint",
    "BedrockRerank",
    "AzureAIChatCompletionsModel",
    "AzureAIAnthropicChatModel",
    "AzureAIOpenAIApiChatModel",
    "ChatCerebras",
    "CohereRerank",
    "FireworksRerank",
    // `langchain_google_vertexai`.
    "VertexAIModelGarden",
    "VertexAIImageCaptioning",
    "VertexAIImageCaptioningChat",
    "VertexAIImageEditorChat",
    "VertexAIImageGeneratorChat",
    "VertexAIVisualQnAChat",
    // `langchain_huggingface` (`HuggingFacePipeline` and `HuggingFaceEmbeddings` run locally).
    "ChatHuggingFace",
    "HuggingFaceEndpoint",
    "HuggingFaceEndpointEmbeddings",
    "HuggingFacePipeline",
    "HuggingFaceEmbeddings",
    // `langchain_ibm`, `langchain_nvidia_ai_endpoints`, `langchain_openrouter`,
    // `langchain_perplexity`.
    "ChatWatsonx",
    "WatsonxLLM",
    "WatsonxEmbeddings",
    "WatsonxRerank",
    "ChatNVIDIA",
    "ChatNVIDIADynamo",
    "NVIDIA",
    "NVIDIAEmbeddings",
    "NVIDIARerank",
    "ChatOpenRouter",
    "ChatPerplexity",
    "PerplexityEmbeddings",
    // Node only: `@langchain/anthropic`, `cohere`, `google`, `mistralai`, `openai` and `xai`.
    "ChatAnthropicMessages",
    "Cohere",
    "ChatGoogle",
    "MistralAI",
    "ChatOpenAICompletions",
    "ChatOpenAIResponses",
    "DallEAPIWrapper",
    "ChatXAIResponses",
];
/// A LlamaIndex model's methods that run it (llama-index-core 0.14.26, read on 9 Dec 2026), its
/// embeddings' and multi-modal models' included.
const LLAMA_METHODS: &[&str] = &[
    ".get_agg_embedding_from_queries",
    ".aget_agg_embedding_from_queries",
    ".chat_with_tools",
    ".achat_with_tools",
    ".stream_chat_with_tools",
    ".astream_chat_with_tools",
    ".predict_and_call",
    ".apredict_and_call",
    ".stream_structured_predict",
    ".astream_structured_predict",
    ".stream",
    ".astream",
    ".get_text_embedding",
    ".get_query_embedding",
    ".get_text_embedding_batch",
    ".aget_text_embedding",
    ".aget_query_embedding",
    ".aget_text_embedding_batch",
    ".complete",
    ".chat",
    ".acomplete",
    ".achat",
    ".stream_complete",
    ".stream_chat",
    ".astream_complete",
    ".astream_chat",
    ".predict",
    ".apredict",
    ".structured_predict",
    ".astructured_predict",
];

/// Whether the audit can price a call of `library`'s `method` from its tokens: not a library it
/// does not price, and not audio, images, video, moderation, OCR, reranking or a hosted agent's
/// turn, whose cost is not in tokens the traces carry. The method is compared in lowercase:
/// `generateSpeech` is speech as much as `audio.speech.create`.
pub fn priced(library: &str, method: &str) -> bool {
    if library_read(library).is_some_and(|r| !r.priced) || not_priced_kind(method) {
        return false;
    }
    const UNPRICED: &[&str] = &[
        "audio.",
        "images.",
        "moderation",
        "speech",
        "transcri",
        "translation",
        "image",
        "video",
        "ocr.",
        "rerank",
        "invoke_agent",
        "invoke_inline_agent",
        "retrieve_and_generate",
        "invoke_flow",
        "sessions.events.send",
    ];
    let method = method.to_ascii_lowercase();
    !UNPRICED.iter().any(|u| method.contains(u))
}
/// Calls on a LangChain model that return another runnable of the same model. `.bind()` keeps
/// the model; `.with_fallbacks([...])` runs it first, so the call is read as its. LlamaIndex's
/// `.as_structured_llm()` keeps its model too.
pub const LC_CHAIN: [&str; 12] = [
    ".as_structured_llm()",
    ".with_structured_output()",
    ".withStructuredOutput()",
    ".bind_tools()",
    ".bindTools()",
    ".with_retry()",
    ".withRetry()",
    ".with_config()",
    ".withConfig()",
    ".bind()",
    ".with_fallbacks()",
    ".withFallbacks()",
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
pub fn class_of(base: &str) -> &str {
    let b = base.strip_suffix("()").unwrap_or(base);
    b.rsplit('.').next().unwrap_or(b)
}

/// The kinds of call the completeness check added whose cost the audit cannot read from tokens
/// at its prices: a batch (`kit/config/models/prices.json` holds standard rates, not batch ones),
/// a realtime or live session (audio, over a socket), an async invoke (a video), a bidirectional
/// stream (speech), a hosted prompt rewrite and a hosted agent's turn. By the method's name, in
/// any case.
fn not_priced_kind(method: &str) -> bool {
    const KINDS: &[&str] = &[
        // Hosted agents' turns: Anthropic's sessions, dreams and deployments, OpenAI's agent
        // sessions and automations, Bedrock's flows, agentic retrieval, query generation and
        // AgentCore runtimes.
        "beta.sessions.",
        "dreams.",
        "deployments.run",
        "agents.sessions.",
        "automations.invocations",
        "flow_execution",
        "flowexecution",
        "agentic_retrieve",
        "agenticretrieve",
        "generate_query",
        "generatequery",
        "invoke_agent_runtime",
        "invokeagentruntime",
        // A SageMaker endpoint: its cost is the endpoint's.
        "invoke_endpoint",
        "invokeendpoint",
        // Batches, at batch rates.
        "batches.",
        "batch.jobs.",
        "create_batch",
        "startbatch",
        // Sessions over a socket, and speech.
        "realtime",
        "live.",
        "livews",
        "forksws",
        "openailive",
        "bidirectional",
        "translate",
        // Videos made apart, OCR, image questions and captions.
        "async_invoke",
        "asyncinvoke",
        "ocr",
        "get_captions",
        "ask_question",
        "optimize_prompt",
        "optimizeprompt",
    ];
    let m = method.to_ascii_lowercase();
    KINDS.iter().any(|k| m.contains(k))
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

/// `x.with_raw_response.create` is `x.create` with the HTTP response kept: the same call. So is
/// `x.with_options(...).create` (or `x.copy(...)`, its other name in the Python SDKs), the same
/// client with other options (a timeout, retries).
fn without_response_views(path: &str) -> String {
    path.replace(".with_raw_response.", ".")
        .replace(".with_streaming_response.", ".")
        .replace(".with_options().", ".")
        .replace(".withOptions().", ".")
        .replace("().copy().", "().")
}

/// Whether `base` (a client made by a call, `openai.OpenAI()`, or a module, `litellm`) is a
/// client or model the catalog knows calls of: one of its methods on it is a call the catalog
/// knows.
pub fn client_base(lang: Lang, base: &str) -> bool {
    const MORE: &[&str] = &[
        ".generate_content",
        ".send_message",
        ".send_message_async",
        ".completion",
        ".acompletion",
        ".embedding",
        ".generateText",
    ];
    let lists: [&[&str]; 16] = [
        OPENAI_METHODS,
        ANTHROPIC_PY_METHODS,
        ANTHROPIC_JS_METHODS,
        MISTRAL_METHODS,
        GROQ_METHODS,
        &BEDROCK_METHODS,
        BEDROCK_AGENT_METHODS,
        GENAI_PY_METHODS,
        GENAI_JS_METHODS,
        GEMINI_JS_METHODS,
        GENAI_CHAT_METHODS,
        OLLAMA_METHODS,
        LC_PY_METHODS,
        LC_JS_METHODS,
        LLAMA_METHODS,
        MORE,
    ];
    lists
        .iter()
        .flat_map(|l| l.iter())
        .any(|m| classify(lang, &format!("{base}{m}")).is_some())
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
    if let Some(f) = path.strip_prefix("litellm.") {
        if LITELLM_FUNCTIONS.contains(&f) || LITELLM_NAMESPACED.contains(&f) {
            return hit(Family::LiteLlm, "litellm", None, f, "", "litellm");
        }
    }
    if let Some(m) = path.strip_prefix("ollama") {
        if OLLAMA_METHODS.contains(&m) {
            return hit(Family::Ollama, "ollama", Some("ollama"), m, "", "ollama");
        }
    }
    match path {
        "google.generativeai.embed_content" | "google.generativeai.embed_content_async" => {
            return hit(
                Family::GenerativeModel,
                "google-generativeai",
                Some("google"),
                &path["google.generativeai".len()..],
                "",
                "google.generativeai",
            )
        }
        // ai-bom: the module-level client of openai 1.x, and the 0.x API's classes (openai 0.28,
        // read on 9 Dec 2026), kept for old code.
        "openai.ChatCompletion.create"
        | "openai.ChatCompletion.acreate"
        | "openai.Completion.create"
        | "openai.Completion.acreate"
        | "openai.Embedding.create"
        | "openai.Embedding.acreate"
        | "openai.Image.create"
        | "openai.Image.acreate"
        | "openai.Image.create_edit"
        | "openai.Image.acreate_edit"
        | "openai.Image.create_variation"
        | "openai.Image.acreate_variation"
        | "openai.Audio.transcribe"
        | "openai.Audio.atranscribe"
        | "openai.Audio.translate"
        | "openai.Audio.atranslate"
        | "openai.Audio.transcribe_raw"
        | "openai.Audio.atranscribe_raw"
        | "openai.Audio.translate_raw"
        | "openai.Audio.atranslate_raw"
        | "openai.Moderation.create"
        | "openai.Moderation.acreate"
        | "openai.Edit.create"
        | "openai.Edit.acreate" => {
            return hit(
                Family::OpenAi,
                "openai",
                Some("openai"),
                &path[7..],
                "",
                "openai",
            )
        }
        // The Claude Agent SDK's `query()` runs an agent's turns (and its older name's).
        "claude_agent_sdk.query" => {
            return hit(
                Family::Anthropic,
                "claude-agent-sdk",
                Some("anthropic"),
                "query",
                "",
                "claude_agent_sdk",
            )
        }
        "claude_code_sdk.query" => {
            return hit(
                Family::Anthropic,
                "claude-code-sdk",
                Some("anthropic"),
                "query",
                "",
                "claude_code_sdk",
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
    // Anthropic's clients, its cloud ones included, and a message thread made on one.
    if let Some(provider) = anthropic_py_provider(&base) {
        if in_list(ANTHROPIC_PY_METHODS) || in_list(ANTHROPIC_LEGACY) {
            return hit(
                Family::Anthropic,
                "anthropic",
                Some(provider),
                method,
                "",
                &base,
            );
        }
    }
    if let Some(provider) = base
        .strip_suffix(".beta.messages.thread()")
        .and_then(anthropic_py_provider)
    {
        if in_list(ANTHROPIC_THREAD_METHODS) {
            return hit(
                Family::Anthropic,
                "anthropic",
                Some(provider),
                method,
                "",
                &base,
            );
        }
    }
    // Vertex AI's language and vision models.
    if let Some((_, methods)) = VERTEX_MODELS.iter().find(|(b, _)| *b == base) {
        if in_list(methods) {
            return hit(
                Family::GenerativeModel,
                "vertexai",
                Some("vertex"),
                method,
                "",
                &base,
            );
        }
    }
    match base.as_str() {
        "openai.OpenAI()" | "openai.AsyncOpenAI()" | "openai.Client()" | "openai.AsyncClient()"
            if in_list(OPENAI_METHODS) =>
        {
            return hit(Family::OpenAi, "openai", Some("openai"), method, "", &base)
        }
        "openai.AzureOpenAI()" | "openai.AsyncAzureOpenAI()" if in_list(OPENAI_METHODS) => {
            return hit(
                Family::OpenAi,
                "openai",
                Some("azure_openai"),
                method,
                "",
                &base,
            )
        }
        "openai.BedrockOpenAI()" | "openai.AsyncBedrockOpenAI()" if in_list(OPENAI_METHODS) => {
            return hit(Family::OpenAi, "openai", Some("bedrock"), method, "", &base)
        }
        "bedrock-runtime()" if in_list(&BEDROCK_METHODS) => {
            return hit(Family::Bedrock, "boto3", Some("bedrock"), method, "", &base)
        }
        "bedrock-agent-runtime()" if in_list(BEDROCK_AGENT_METHODS) => {
            return hit(Family::Bedrock, "boto3", Some("bedrock"), method, "", &base)
        }
        "sagemaker-runtime()" if in_list(SAGEMAKER_METHODS) => {
            return hit(
                Family::Bedrock,
                "boto3",
                Some("sagemaker"),
                method,
                "",
                &base,
            )
        }
        "bedrock-agentcore()" if in_list(AGENTCORE_METHODS) => {
            return hit(Family::Bedrock, "boto3", Some("bedrock"), method, "", &base)
        }
        "groq.Groq()" | "groq.AsyncGroq()" if in_list(GROQ_METHODS) => {
            return hit(Family::OpenAi, "groq", Some("groq"), method, "", &base)
        }
        "mistralai.Mistral()" | "mistralai.client.Mistral()" if in_list(MISTRAL_METHODS) => {
            return hit(
                Family::OpenAi,
                "mistralai",
                Some("mistral"),
                method,
                "",
                &base,
            )
        }
        // Mistral's models on Azure and Google Cloud.
        "mistralai.azure.client.MistralAzure()" if in_list(MISTRAL_METHODS) => {
            return hit(
                Family::OpenAi,
                "mistralai",
                Some("azure_ai"),
                method,
                "",
                &base,
            )
        }
        "mistralai.gcp.client.MistralGCP()" if in_list(MISTRAL_METHODS) => {
            return hit(
                Family::OpenAi,
                "mistralai",
                Some("vertex"),
                method,
                "",
                &base,
            )
        }
        // A deployed model's endpoint, and the prediction service under it.
        "google.cloud.aiplatform.Endpoint()" if in_list(AIPLATFORM_ENDPOINT_METHODS) => {
            return hit(
                Family::OpenAi,
                "google-cloud-aiplatform",
                Some("vertex"),
                method,
                "",
                &base,
            )
        }
        "google.cloud.aiplatform_v1.PredictionServiceClient()"
        | "google.cloud.aiplatform_v1beta1.PredictionServiceClient()"
            if in_list(PREDICTION_PY_METHODS) =>
        {
            return hit(
                Family::OpenAi,
                "google-cloud-aiplatform",
                Some("vertex"),
                method,
                "",
                &base,
            )
        }
        "google.genai.Client().chats.create()" | "google.genai.Client().aio.chats.create()"
            if in_list(GENAI_CHAT_METHODS) =>
        {
            return hit(
                Family::GoogleGenai,
                "google-genai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "google.genai.Client()" if in_list(GENAI_PY_METHODS) => {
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
        | "vertexai.generative_models.GenerativeModel.from_cached_content()"
        | "vertexai.preview.generative_models.GenerativeModel.from_cached_content()"
            if method == ".generate_content" || method == ".generate_content_async" =>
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
        "vertexai.generative_models.GenerativeModel().start_chat()"
        | "vertexai.preview.generative_models.GenerativeModel().start_chat()"
            if method == ".send_message" || method == ".send_message_async" =>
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
        "google.generativeai.GenerativeModel().start_chat()"
        | "google.generativeai.GenerativeModel.from_cached_content().start_chat()"
        | "google.generativeai.ChatSession()"
            if method == ".send_message" || method == ".send_message_async" =>
        {
            return hit(
                Family::GenerativeModel,
                "google-generativeai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "google.generativeai.GenerativeModel()"
        | "google.generativeai.GenerativeModel.from_cached_content()"
            if method == ".generate_content" || method == ".generate_content_async" =>
        {
            return hit(
                Family::GenerativeModel,
                "google-generativeai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "ollama.Client()" | "ollama.AsyncClient()" if in_list(OLLAMA_METHODS) => {
            return hit(Family::Ollama, "ollama", Some("ollama"), method, "", &base)
        }
        // A client's query sends a message, and its connect sends one when given a prompt: the
        // agent's turns run.
        "claude_agent_sdk.ClaudeSDKClient()" if method == ".query" || method == ".connect" => {
            return hit(
                Family::Anthropic,
                "claude-agent-sdk",
                Some("anthropic"),
                method,
                "",
                &base,
            )
        }
        "claude_code_sdk.ClaudeSDKClient()" if method == ".query" || method == ".connect" => {
            return hit(
                Family::Anthropic,
                "claude-code-sdk",
                Some("anthropic"),
                method,
                "",
                &base,
            )
        }
        // A litellm router's own methods, over the router's deployments.
        "litellm.Router()" | "litellm.router.Router()"
            if LITELLM_ROUTER_METHODS.contains(&method.trim_start_matches('.')) =>
        {
            return hit(Family::LiteLlm, "litellm", None, method, "", &base)
        }
        _ => {}
    }
    let root = base.split('.').next().unwrap_or("");
    let class = class_of(&base);
    // `init_chat_model(...)` and `init_embeddings(...)` build a model of any provider;
    // `create_agent(model=...)` and LangGraph's `create_react_agent(model, tools)` an agent
    // that runs one.
    let entry_point = matches!(
        class,
        "init_chat_model" | "init_embeddings" | "create_agent" | "create_react_agent"
    );
    if (root.starts_with("langchain") || root == "langgraph")
        && (LC_CLASSES.contains(&class) || entry_point)
        && in_list(LC_PY_METHODS)
    {
        return hit(Family::LangChain, "langchain", None, method, class, &base);
    }
    if (base.starts_with("llama_index.llms.")
        || base.starts_with("llama_index.embeddings.")
        || base.starts_with("llama_index.multi_modal_llms."))
        && in_list(LLAMA_METHODS)
    {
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

/// litellm's module functions that call a model (litellm 1.113.0, read on 9 Dec 2026).
const LITELLM_FUNCTIONS: &[&str] = &[
    "completion",
    "acompletion",
    "text_completion",
    "atext_completion",
    "batch_completion",
    "responses",
    "aresponses",
    "embedding",
    "aembedding",
    "transcription",
    "atranscription",
    "speech",
    "aspeech",
    "image_generation",
    "aimage_generation",
    "moderation",
    "amoderation",
    "rerank",
    "arerank",
    "completion_with_retries",
    "acompletion_with_retries",
    "batch_completion_models",
    "batch_completion_models_all_responses",
    "image_edit",
    "aimage_edit",
    "ocr",
    "aocr",
    "anthropic_messages",
    "generate_content",
    "agenerate_content",
    "video_generation",
    "avideo_generation",
    "video_remix",
    "avideo_remix",
    "video_edit",
    "avideo_edit",
    "video_extension",
    "avideo_extension",
    "image_variation",
    "aimage_variation",
    "create_batch",
    "acreate_batch",
    "decisions",
    "adecisions",
    "compact_responses",
    "acompact_responses",
    "extraction",
    "aextraction",
    "query",
    "aquery",
    "systemone",
    "asystemone",
    "adapter_completion",
    "aadapter_completion",
    "aadapter_generate_content",
    "run_thread",
    "arun_thread",
    "run_thread_stream",
    "arun_thread_stream",
    "run_tool_loop",
    "arun_tool_loop",
    "completion_with_fallbacks",
    "async_completion_with_fallbacks",
    "responses_with_retries",
    "aresponses_with_retries",
];
/// litellm's namespaced module calls (`litellm.anthropic.messages.create(...)`).
const LITELLM_NAMESPACED: &[&str] = &[
    "anthropic.messages.create",
    "anthropic.messages.acreate",
    "anthropic.create",
    "anthropic.acreate",
    "interactions.create",
    "interactions.acreate",
    "llm_passthrough_route",
    "allm_passthrough_route",
];
/// A litellm `Router`'s own methods that call a model: not the module's list, since ten of the
/// module's names (`transcription`, `speech`, `completion_with_retries`...) are absent from a
/// Router, which has only their async twins, and it has its own batch, schedule and realtime
/// calls.
const LITELLM_ROUTER_METHODS: &[&str] = &[
    "completion",
    "acompletion",
    "text_completion",
    "atext_completion",
    "responses",
    "aresponses",
    "embedding",
    "aembedding",
    "atranscription",
    "aspeech",
    "image_generation",
    "aimage_generation",
    "amoderation",
    "arerank",
    "aimage_edit",
    "abatch_completion",
    "abatch_completion_one_model_multiple_requests",
    "abatch_completion_fastest_response",
    "schedule_acompletion",
    "acreate_batch",
    "anthropic_messages",
    "aanthropic_messages",
    "generate_content",
    "agenerate_content",
    "generate_content_stream",
    "agenerate_content_stream",
    "ocr",
    "aocr",
    "video_generation",
    "avideo_generation",
    "video_remix",
    "avideo_remix",
    "video_edit",
    "avideo_edit",
    "video_extension",
    "avideo_extension",
    "acompact_responses",
    "decisions",
    "adecisions",
    "extraction",
    "aextraction",
    "systemone",
    "asystemone",
    "aadapter_completion",
    "aadapter_generate_content",
    "acreate_realtime_transcription_session",
    "arealtime_calls",
    "arealtime_translation_calls",
    "arun_thread",
    "create_interaction",
    "acreate_interaction",
];
/// The Vercel AI SDK's functions that call a model (`ai` 7.1.3, read on 9 Dec 2026).
/// `experimental_generateImage` exists in `ai` 4 and 5 only, kept for old code.
const VERCEL_FUNCTIONS: &[&str] = &[
    "generateText",
    "generateObject",
    "streamText",
    "streamObject",
    "embed",
    "embedMany",
    "generateImage",
    "experimental_generateImage",
    "transcribe",
    "experimental_transcribe",
    "generateSpeech",
    "experimental_generateSpeech",
    "rerank",
    "experimental_generateVideo",
    "experimental_startVideo",
    "experimental_streamSpeech",
    "experimental_streamTranscribe",
    "experimental_streamTranslate",
    "streamTranscription",
    "streamSpeechTranslation",
    "experimental_decide",
    "experimental_extract",
    "experimental_evaluate",
    "experimental_startBatch",
    "experimental_streamLanguageModelCall",
    "experimental_streamTextLowMemory",
    "createAgentUIStream",
    "createAgentUIStreamResponse",
    "pipeAgentUIStreamToResponse",
];
/// The AI SDK's agent classes: `generate` and `stream` run the agent's loop over its model.
const VERCEL_AGENTS: &[&str] = &["ai.ToolLoopAgent()", "ai.Experimental_Agent()"];

/// openai-node's socket sessions, by module and class: one opened on a model, by the constructor
/// or the class's static `create`.
const OPENAI_REALTIME_JS: &[(&str, &str)] = &[
    ("openai/realtime/ws", "OpenAIRealtimeWS"),
    ("openai/realtime/websocket", "OpenAIRealtimeWebSocket"),
    ("openai/beta/realtime/ws", "OpenAIRealtimeWS"),
    ("openai/beta/realtime/websocket", "OpenAIRealtimeWebSocket"),
    (
        "openai/realtime/translations/ws",
        "OpenAIRealtimeTranslationWS",
    ),
    ("openai/realtime/webrtc", "OpenAIRealtimeWebRTC"),
    ("openai/live/webrtc", "OpenAILiveWebRTC"),
    ("openai/resources/responses/ws", "ResponsesWS"),
    ("openai/resources/beta/responses/ws", "ResponsesWS"),
    ("openai/resources/live/ws", "LiveWS"),
    ("openai/resources/live/forks/ws", "ForksWS"),
];

fn javascript(path: &str) -> Option<Hit> {
    if let Some(f) = path.strip_prefix("ai.") {
        if VERCEL_FUNCTIONS.contains(&f) {
            return hit(Family::Vercel, "ai", None, f, "", "ai");
        }
    }
    // `@ai-sdk/rsc`'s `streamUI` streams a model's answer as UI.
    if path == "@ai-sdk/rsc.streamUI" {
        return hit(Family::Vercel, "ai", None, "streamUI", "", "@ai-sdk/rsc");
    }
    for (module, class) in OPENAI_REALTIME_JS {
        let Some(rest) = path.strip_prefix(module).and_then(|r| r.strip_prefix('.')) else {
            continue;
        };
        if rest == *class || rest.strip_suffix(".create") == Some(*class) {
            return hit(Family::OpenAi, "openai", Some("openai"), rest, "", module);
        }
    }
    // The Claude Agent SDK's `query()` runs an agent's turns (and its browser build's, and the
    // Claude Code SDK's, whose 1.0.50 to 2.0.0 had it; it is a CLI only since).
    for (module, library) in [
        (
            "@anthropic-ai/claude-agent-sdk",
            "@anthropic-ai/claude-agent-sdk",
        ),
        (
            "@anthropic-ai/claude-agent-sdk/browser",
            "@anthropic-ai/claude-agent-sdk",
        ),
        ("@anthropic-ai/claude-code", "@anthropic-ai/claude-code"),
    ] {
        if path.strip_prefix(module) == Some(".query") {
            return hit(
                Family::Anthropic,
                library,
                Some("anthropic"),
                "query",
                "",
                module,
            );
        }
    }
    // SageMaker's runtime and Bedrock AgentCore: command objects sent by their clients.
    for (prefix, commands, library, provider) in [
        (
            "@aws-sdk/client-sagemaker-runtime.",
            SAGEMAKER_COMMANDS,
            "@aws-sdk/client-sagemaker-runtime",
            "sagemaker",
        ),
        (
            "@aws-sdk/client-bedrock-agentcore.",
            AGENTCORE_COMMANDS,
            "@aws-sdk/client-bedrock-agentcore",
            "bedrock",
        ),
    ] {
        if let Some(cmd) = path.strip_prefix(prefix) {
            if commands.contains(&cmd) {
                return hit(
                    Family::BedrockCommand,
                    library,
                    Some(provider),
                    cmd,
                    "",
                    path,
                );
            }
        }
    }
    if let Some(cmd) = path.strip_prefix("@aws-sdk/client-bedrock-agent-runtime.") {
        if BEDROCK_AGENT_COMMANDS.contains(&cmd) {
            return hit(
                Family::BedrockCommand,
                "@aws-sdk/client-bedrock-agent-runtime",
                Some("bedrock"),
                cmd,
                "",
                path,
            );
        }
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
    for module in [
        "ollama",
        "ollama.default",
        "ollama/browser",
        "ollama/browser.default",
    ] {
        if let Some(m) = path.strip_prefix(module) {
            if OLLAMA_METHODS.contains(&m) {
                return hit(Family::Ollama, "ollama", Some("ollama"), m, "", module);
            }
        }
    }
    let (base, method) = split(path)?;
    let in_list = |list: &[&str]| list.contains(&method);
    // The AWS SDK's aggregated clients: each method sends its command.
    for (client, methods, library, provider) in [
        (
            "@aws-sdk/client-bedrock-runtime.BedrockRuntime()",
            BEDROCK_RUNTIME_JS_METHODS,
            "@aws-sdk/client-bedrock-runtime",
            "bedrock",
        ),
        (
            "@aws-sdk/client-bedrock-agent-runtime.BedrockAgentRuntime()",
            BEDROCK_AGENT_JS_METHODS,
            "@aws-sdk/client-bedrock-agent-runtime",
            "bedrock",
        ),
        (
            "@aws-sdk/client-sagemaker-runtime.SageMakerRuntime()",
            SAGEMAKER_JS_METHODS,
            "@aws-sdk/client-sagemaker-runtime",
            "sagemaker",
        ),
    ] {
        if base == client && in_list(methods) {
            return hit(
                Family::BedrockCommand,
                library,
                Some(provider),
                method,
                "",
                &base,
            );
        }
    }
    // Vertex AI's prediction service for Node.
    if matches!(
        base.as_str(),
        "@google-cloud/aiplatform.PredictionServiceClient()"
            | "@google-cloud/aiplatform.v1.PredictionServiceClient()"
            | "@google-cloud/aiplatform.v1beta1.PredictionServiceClient()"
    ) && in_list(PREDICTION_JS_METHODS)
    {
        return hit(
            Family::OpenAi,
            "@google-cloud/aiplatform",
            Some("vertex"),
            method,
            "",
            &base,
        );
    }
    // Anthropic's clients, those of its bedrock, vertex and foundry SDKs included, and a message
    // thread made on one: named by the SDK's own package, as its leads are.
    if let Some(provider) = anthropic_js_provider(&base) {
        if in_list(ANTHROPIC_JS_METHODS) || in_list(ANTHROPIC_LEGACY) {
            return hit(
                Family::Anthropic,
                "@anthropic-ai/sdk",
                Some(provider),
                method,
                "",
                &base,
            );
        }
    }
    if let Some(provider) = base
        .strip_suffix(".beta.messages.thread()")
        .and_then(anthropic_js_provider)
    {
        if in_list(ANTHROPIC_THREAD_METHODS) {
            return hit(
                Family::Anthropic,
                "@anthropic-ai/sdk",
                Some(provider),
                method,
                "",
                &base,
            );
        }
    }
    match base.as_str() {
        "openai()" | "openai.default()" | "openai.OpenAI()" if in_list(OPENAI_METHODS) => {
            return hit(Family::OpenAi, "openai", Some("openai"), method, "", &base)
        }
        "openai.AzureOpenAI()" if in_list(OPENAI_METHODS) => {
            return hit(
                Family::OpenAi,
                "openai",
                Some("azure_openai"),
                method,
                "",
                &base,
            )
        }
        "openai.BedrockOpenAI()" if in_list(OPENAI_METHODS) => {
            return hit(Family::OpenAi, "openai", Some("bedrock"), method, "", &base)
        }
        "groq-sdk()" | "groq-sdk.default()" | "groq-sdk.Groq()" if in_list(GROQ_METHODS) => {
            return hit(Family::OpenAi, "groq-sdk", Some("groq"), method, "", &base)
        }
        "@mistralai/mistralai.Mistral()" if in_list(MISTRAL_METHODS) => {
            return hit(
                Family::OpenAi,
                "@mistralai/mistralai",
                Some("mistral"),
                method,
                "",
                &base,
            )
        }
        "@google/genai.GoogleGenAI().chats.create()" if in_list(GENAI_CHAT_METHODS) => {
            return hit(
                Family::GoogleGenai,
                "@google/genai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "@google/generative-ai.GoogleGenerativeAI().getGenerativeModel()"
        | "@google/generative-ai.GoogleGenerativeAI().getGenerativeModelFromCachedContent()"
        | "@google/generative-ai.GenerativeModel()"
            if in_list(GEMINI_JS_METHODS) =>
        {
            return hit(
                Family::GenerativeModel,
                "@google/generative-ai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "@google/generative-ai.GoogleGenerativeAI().getGenerativeModel().startChat()"
            if in_list(GENAI_CHAT_METHODS) =>
        {
            return hit(
                Family::GenerativeModel,
                "@google/generative-ai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "@google/genai.GoogleGenAI()" if in_list(GENAI_JS_METHODS) => {
            return hit(
                Family::GoogleGenai,
                "@google/genai",
                Some("google"),
                method,
                "",
                &base,
            )
        }
        "ollama.Ollama()" | "ollama/browser.Ollama()" if in_list(OLLAMA_METHODS) => {
            return hit(Family::Ollama, "ollama", Some("ollama"), method, "", &base)
        }
        _ => {}
    }
    let class = class_of(&base);
    if VERCEL_AGENTS.contains(&base.as_str()) && matches!(method, ".generate" | ".stream") {
        return hit(Family::Vercel, "ai", None, method, class, &base);
    }
    // `initChatModel(...)` of `langchain/chat_models/universal` (or of `langchain`) builds a
    // model of any provider; `createAgent({ model })` of `langchain` and LangGraph's
    // `createReactAgent({ llm, tools })` an agent that runs one.
    let universal = (base.starts_with("langchain/chat_models/universal")
        && class == "initChatModel")
        || matches!(
            base.as_str(),
            "langchain.initChatModel()"
                | "langchain.createAgent()"
                | "@langchain/langgraph/prebuilt.createReactAgent()"
        );
    if (universal || (base.starts_with("@langchain/") && LC_CLASSES.contains(&class)))
        && in_list(LC_JS_METHODS)
    {
        return hit(Family::LangChain, "@langchain", None, method, class, &base);
    }
    None
}

/// The provider a LangChain chat or embedding class talks to.
pub fn langchain_provider(class: &str) -> Option<&'static str> {
    Some(match class {
        "ChatOpenAI" | "OpenAIEmbeddings" => "openai",
        "AzureChatOpenAI" | "AzureOpenAIEmbeddings" => "azure_openai",
        "ChatAnthropic" => "anthropic",
        "ChatBedrock" | "ChatBedrockConverse" | "BedrockEmbeddings" => "bedrock",
        "ChatVertexAI" | "VertexAIEmbeddings" => "vertex",
        "ChatGoogleGenerativeAI" | "GoogleGenerativeAIEmbeddings" => "google",
        "ChatOllama" | "OllamaEmbeddings" => "ollama",
        "ChatGroq" => "groq",
        "ChatMistralAI" | "MistralAIEmbeddings" => "mistral",
        "ChatCohere" | "CohereEmbeddings" => "cohere",
        "ChatFireworks" => "fireworks",
        "ChatTogether" => "together",
        "ChatXAI" => "xai",
        "ChatDeepSeek" => "deepseek",
        "OpenAI" => "openai",
        "AzureOpenAI" => "azure_openai",
        "AnthropicLLM" => "anthropic",
        "BedrockLLM" => "bedrock",
        "VertexAI" => "vertex",
        "GoogleGenerativeAI" => "google",
        "OllamaLLM" | "Ollama" => "ollama",
        "Fireworks" | "FireworksEmbeddings" | "FireworksRerank" => "fireworks",
        "Together" | "TogetherEmbeddings" => "together",
        "ChatAnthropicBedrock"
        | "ChatAnthropicMantle"
        | "ChatOpenAIMantle"
        | "ChatBedrockNovaSonic"
        | "BedrockRerank" => "bedrock",
        "SagemakerEndpoint" => "sagemaker",
        "AzureAIChatCompletionsModel" | "AzureAIAnthropicChatModel" => "azure_ai",
        "AzureAIOpenAIApiChatModel" => "azure_openai",
        "ChatCerebras" => "cerebras",
        "CohereRerank" | "Cohere" => "cohere",
        "VertexAIModelGarden"
        | "VertexAIImageCaptioning"
        | "VertexAIImageCaptioningChat"
        | "VertexAIImageEditorChat"
        | "VertexAIImageGeneratorChat"
        | "VertexAIVisualQnAChat" => "vertex",
        "ChatHuggingFace" | "HuggingFaceEndpoint" | "HuggingFaceEndpointEmbeddings" => {
            "huggingface"
        }
        // These run the model in the app's own process.
        "HuggingFacePipeline" | "HuggingFaceEmbeddings" => "local",
        "ChatWatsonx" | "WatsonxLLM" | "WatsonxEmbeddings" | "WatsonxRerank" => "watsonx",
        "ChatNVIDIA" | "ChatNVIDIADynamo" | "NVIDIA" | "NVIDIAEmbeddings" | "NVIDIARerank" => {
            "nvidia"
        }
        "ChatOpenRouter" => "openrouter",
        "ChatPerplexity" | "PerplexityEmbeddings" => "perplexity",
        "ChatAnthropicMessages" => "anthropic",
        "ChatGoogle" => "google",
        "MistralAI" => "mistral",
        "ChatOpenAICompletions" | "ChatOpenAIResponses" | "DallEAPIWrapper" => "openai",
        "ChatXAIResponses" => "xai",
        _ => return None,
    })
}

/// Tracing an app may already have, by a module it imports: Langfuse's and LangSmith's packages
/// in either language, and in JavaScript OpenTelemetry's own set-up through `@vercel/otel` or the
/// Node SDK. The name is the one `tracer::existing_tracing` takes.
pub fn tracing_tool(lang: Lang, module: &str) -> Option<&'static str> {
    let is = |name: &str| module_of(lang, module, name);
    if is("langfuse") || (!lang.is_python() && module.starts_with("langfuse-")) {
        return Some("langfuse");
    }
    if !lang.is_python() && module.starts_with("@langfuse/") {
        return Some("langfuse");
    }
    if is("langsmith") {
        return Some("langsmith");
    }
    if lang.is_python() {
        return None;
    }
    ["@vercel/otel", "@opentelemetry/sdk-node"]
        .into_iter()
        .find(|&name| is(name))
}

/// The provider a LangChain provider package talks to: `langchain_openai` in Python,
/// `@langchain/openai` in JavaScript. None for the rest of LangChain.
pub fn langchain_package_provider(module: &str) -> Option<&'static str> {
    let package = module
        .strip_prefix("langchain_")
        .or_else(|| module.strip_prefix("@langchain/"))?;
    let package = package.split(['.', '/']).next().unwrap_or(package);
    Some(match package.replace('-', "_").as_str() {
        "openai" => "openai",
        "anthropic" => "anthropic",
        "aws" => "bedrock",
        "google_vertexai" => "vertex",
        "google_genai" => "google",
        "ollama" => "ollama",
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
    // litellm's `provider/model` (and LangChain's `model_provider`) for the providers the audit
    // does not price; only with a `/`, since `mistral:7b` is a local model's tag.
    if lower.contains('/') {
        let unpriced = match prefix {
            "groq" => Some("groq"),
            "mistral" | "mistralai" => Some("mistral"),
            "cohere" | "cohere_chat" => Some("cohere"),
            "together_ai" | "together" => Some("together"),
            "fireworks_ai" | "fireworks" => Some("fireworks"),
            "deepseek" => Some("deepseek"),
            "xai" => Some("xai"),
            "openrouter" => Some("openrouter"),
            "perplexity" => Some("perplexity"),
            "huggingface" => Some("huggingface"),
            "nvidia_nim" | "nvidia" => Some("nvidia"),
            "cerebras" => Some("cerebras"),
            "watsonx" | "ibm" => Some("watsonx"),
            "sagemaker" => Some("sagemaker"),
            "replicate" => Some("replicate"),
            _ => None,
        };
        if unpriced.is_some() {
            return unpriced;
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
        "@ai-sdk/groq" => "groq",
        "@ai-sdk/mistral" => "mistral",
        "@ai-sdk/cohere" => "cohere",
        "@ai-sdk/togetherai" => "together",
        "@ai-sdk/fireworks" => "fireworks",
        "@ai-sdk/deepseek" => "deepseek",
        "@ai-sdk/xai" => "xai",
        "@ai-sdk/perplexity" => "perplexity",
        "@ai-sdk/cerebras" => "cerebras",
        _ => return None,
    })
}

/// Whether the audit prices a call to the provider its label names (`CallSite.provider`), for an
/// SDK's own client and a framework's class alike: OpenAI, Azure OpenAI and an Azure AI Foundry
/// address (`azure`, the same Azure service, priced by the model as Azure OpenAI is), Anthropic,
/// Bedrock, Vertex AI and Gemini, and Anthropic's own clients for its other hosts (`foundry`,
/// `aws`), which the price list prices at Anthropic's rates as it does Bedrock. Not another
/// provider (`groq`, `mistral`, `together`, ...), not a local server (`ollama`, `self-hosted`: a
/// local model is left out of the price list on purpose), and not an address the kit does not
/// know (`openai-compatible (...)`: the kit cannot tell who serves it). A provider the scan could
/// not tell (`unknown`) is not judged here: it counts as priced.
pub fn label_priced(provider: &str) -> bool {
    matches!(
        provider,
        "openai"
            | "azure_openai"
            | "azure"
            | "anthropic"
            | "bedrock"
            | "vertex"
            | "google"
            | "foundry"
            | "aws"
            | "unknown"
    )
}

/// The provider a `llama_index.llms.<module>` (or `llama_index.embeddings.<module>`, or
/// `llama_index.multi_modal_llms.<module>`) class talks to.
pub fn llama_provider(base: &str) -> String {
    let module = base
        .strip_prefix("llama_index.llms.")
        .or_else(|| base.strip_prefix("llama_index.embeddings."))
        .or_else(|| base.strip_prefix("llama_index.multi_modal_llms."))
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
const PY_LEADS: &[(&str, &str, bool)] = &[
    ("openai", "openai", true),
    ("anthropic", "anthropic", true),
    ("litellm", "litellm", true),
    // A local server's model: the price list leaves it out on purpose.
    ("ollama", "ollama", false),
    ("google.genai", "google-genai", true),
    ("google.generativeai", "google-generativeai", true),
    ("vertexai", "vertexai", true),
    ("boto3", "boto3", true),
    ("langchain_openai", "langchain", true),
    ("langchain_anthropic", "langchain", true),
    ("langchain_aws", "langchain", true),
    ("langchain_google_vertexai", "langchain", true),
    ("langchain_google_genai", "langchain", true),
    ("langchain_ollama", "langchain", false),
    ("langchain.chat_models", "langchain", true),
    ("langchain.embeddings", "langchain", true),
    ("langchain_groq", "langchain", true),
    ("langchain_mistralai", "langchain", true),
    ("langchain_cohere", "langchain", true),
    ("langchain_fireworks", "langchain", true),
    ("langchain_together", "langchain", true),
    ("langchain_xai", "langchain", true),
    ("langchain_deepseek", "langchain", true),
    ("langchain_community.chat_models", "langchain", true),
    ("langchain_community.embeddings", "langchain", true),
    ("langchain.llms", "langchain", true),
    ("langchain_community.llms", "langchain", true),
    ("mistralai", "mistralai", false),
    ("cohere", "cohere", false),
    ("groq", "groq", false),
    ("together", "together", false),
    ("huggingface_hub", "huggingface_hub", false),
    ("replicate", "replicate", false),
    ("google.cloud.aiplatform", "google-cloud-aiplatform", false),
    (
        "google.cloud.aiplatform_v1",
        "google-cloud-aiplatform",
        false,
    ),
    (
        "google.cloud.aiplatform_v1beta1",
        "google-cloud-aiplatform",
        false,
    ),
    ("zeroentropy", "zeroentropy", false),
    ("sarvamai", "sarvamai", false),
    ("langchain.agents", "langchain", true),
    ("langgraph", "langchain", true),
    ("claude_agent_sdk", "claude-agent-sdk", false),
    ("claude_code_sdk", "claude-code-sdk", false),
];

/// JavaScript packages that make a lead.
const JS_LEADS: &[(&str, &str, bool)] = &[
    ("openai", "openai", true),
    ("@anthropic-ai/sdk", "@anthropic-ai/sdk", true),
    // Anthropic's cloud SDKs: the same client, named as the SDK's own package.
    ("@anthropic-ai/bedrock-sdk", "@anthropic-ai/sdk", true),
    ("@anthropic-ai/vertex-sdk", "@anthropic-ai/sdk", true),
    ("@anthropic-ai/foundry-sdk", "@anthropic-ai/sdk", true),
    ("@langchain/langgraph/prebuilt", "@langchain", true),
    ("ai", "ai", true),
    ("@google/genai", "@google/genai", true),
    ("@google/generative-ai", "@google/generative-ai", true),
    (
        "@aws-sdk/client-bedrock-runtime",
        "@aws-sdk/client-bedrock-runtime",
        true,
    ),
    ("ollama", "ollama", false),
    ("@langchain/openai", "@langchain", true),
    ("@langchain/anthropic", "@langchain", true),
    ("@langchain/aws", "@langchain", true),
    ("@langchain/google-vertexai", "@langchain", true),
    ("@langchain/google-genai", "@langchain", true),
    ("@langchain/ollama", "@langchain", false),
    ("@langchain/groq", "@langchain", true),
    ("@langchain/mistralai", "@langchain", true),
    ("@langchain/cohere", "@langchain", true),
    ("@langchain/xai", "@langchain", true),
    ("@langchain/deepseek", "@langchain", true),
    ("@langchain/community/chat_models", "@langchain", true),
    ("@langchain/community/embeddings", "@langchain", true),
    ("@langchain/community/llms", "@langchain", true),
    ("langchain/chat_models/universal", "@langchain", true),
    ("@mistralai/mistralai", "@mistralai/mistralai", false),
    ("cohere-ai", "cohere-ai", false),
    ("groq-sdk", "groq-sdk", false),
    ("together-ai", "together-ai", false),
    ("@huggingface/inference", "@huggingface/inference", false),
    ("replicate", "replicate", false),
    (
        "@google-cloud/aiplatform",
        "@google-cloud/aiplatform",
        false,
    ),
    ("zeroentropy", "zeroentropy", false),
    ("sarvamai", "sarvamai", false),
    (
        "@anthropic-ai/claude-agent-sdk",
        "@anthropic-ai/claude-agent-sdk",
        false,
    ),
    (
        "@anthropic-ai/claude-code",
        "@anthropic-ai/claude-code",
        false,
    ),
    (
        "@aws-sdk/client-bedrock-agent-runtime",
        "@aws-sdk/client-bedrock-agent-runtime",
        false,
    ),
    (
        "@aws-sdk/client-sagemaker-runtime",
        "@aws-sdk/client-sagemaker-runtime",
        false,
    ),
    (
        "@aws-sdk/client-bedrock-agentcore",
        "@aws-sdk/client-bedrock-agentcore",
        false,
    ),
];

/// A framework's model base types: an import of one is a `model_type` lead, since a model object
/// handed in from elsewhere (a flow node's, a registry's) may be called near it. A module whose
/// every import is a model type (LangChain's), or one base class by name (LlamaIndex's `LLM`, whose
/// module also holds message types). The library, as the lead tables name it.
const PY_MODEL_TYPES: &[(&str, &str)] = &[
    ("langchain_core.language_models", "langchain"),
    ("langchain_core.embeddings", "langchain"),
    ("langchain.llms.base", "langchain"),
    ("langchain.chat_models.base", "langchain"),
    ("langchain.embeddings.base", "langchain"),
    ("langchain.base_language", "langchain"),
    ("langchain.schema.language_model", "langchain"),
    ("llama_index.core.llms.LLM", "llama-index"),
    ("llama_index.core.llms.CustomLLM", "llama-index"),
    ("llama_index.core.llms.FunctionCallingLLM", "llama-index"),
    ("llama_index.core.llms.llm.LLM", "llama-index"),
    ("llama_index.core.base.llms.base.BaseLLM", "llama-index"),
    ("llama_index.core.embeddings.BaseEmbedding", "llama-index"),
    (
        "llama_index.core.base.embeddings.base.BaseEmbedding",
        "llama-index",
    ),
];
const JS_MODEL_TYPES: &[(&str, &str)] = &[
    ("@langchain/core/language_models", "@langchain"),
    ("@langchain/core/embeddings", "@langchain"),
    ("langchain/chat_models/base", "@langchain"),
    ("langchain/llms/base", "@langchain"),
    ("langchain/embeddings/base", "@langchain"),
    ("langchain/base_language", "@langchain"),
];

/// The framework whose model base type `module` is (`langchain_core.language_models.BaseChatModel`
/// as the import names it, `@langchain/core/language_models/chat_models`), and whether the
/// catalog prices it: a `model_type` lead.
pub fn model_type_library(lang: Lang, module: &str) -> Option<(&'static str, bool)> {
    let table = if lang.is_python() {
        PY_MODEL_TYPES
    } else {
        JS_MODEL_TYPES
    };
    table
        .iter()
        .find(|(name, _)| module_of(lang, module, name))
        .map(|(_, library)| (*library, true))
}

/// Provider key variables: a read of one through `os.environ`, `os.getenv` or `process.env` is a
/// `key_variable` lead. The library is the one the lead tables use, for Python then JavaScript,
/// and whether the catalog prices it.
const KEY_VARIABLES: &[(&str, &str, &str, bool)] = &[
    ("OPENAI_API_KEY", "openai", "openai", true),
    ("AZURE_OPENAI_API_KEY", "openai", "openai", true),
    ("ANTHROPIC_API_KEY", "anthropic", "@anthropic-ai/sdk", true),
    ("GOOGLE_API_KEY", "google-genai", "@google/genai", true),
    ("GEMINI_API_KEY", "google-genai", "@google/genai", true),
    (
        "GOOGLE_GENERATIVE_AI_API_KEY",
        "google-genai",
        "@google/genai",
        true,
    ),
    (
        "MISTRAL_API_KEY",
        "mistralai",
        "@mistralai/mistralai",
        false,
    ),
    ("GROQ_API_KEY", "groq", "groq-sdk", false),
    ("COHERE_API_KEY", "cohere", "cohere-ai", false),
    ("CO_API_KEY", "cohere", "cohere-ai", false),
    ("TOGETHER_API_KEY", "together", "together-ai", false),
    (
        "HUGGINGFACEHUB_API_TOKEN",
        "huggingface_hub",
        "@huggingface/inference",
        false,
    ),
    (
        "HUGGINGFACE_API_KEY",
        "huggingface_hub",
        "@huggingface/inference",
        false,
    ),
    ("REPLICATE_API_TOKEN", "replicate", "replicate", false),
];

/// The library a provider key variable (`OPENAI_API_KEY`) belongs to, and whether the catalog
/// prices it.
pub fn key_library(lang: Lang, variable: &str) -> Option<(&'static str, bool)> {
    KEY_VARIABLES
        .iter()
        .find(|(name, _, _, _)| *name == variable)
        .map(|(_, py, js, priced)| (if lang.is_python() { *py } else { *js }, *priced))
}

/// The provider a library's own client talks to (`openai` for `openai`, `google` for
/// `@google/genai`), when the library fixes one.
pub fn library_provider(library: &str) -> Option<&'static str> {
    library_read(library).and_then(|r| r.provider)
}

/// The client constructors that take the API key as their first argument
/// (`cohere.ClientV2("...")`, `new GoogleGenerativeAI("...")`), by resolved path.
pub fn key_constructor(path: &str) -> bool {
    matches!(
        path,
        "cohere.Client"
            | "cohere.ClientV2"
            | "cohere.AsyncClient"
            | "cohere.AsyncClientV2"
            | "@google/generative-ai.GoogleGenerativeAI"
            | "@huggingface/inference.HfInference"
            | "@huggingface/inference.InferenceClient"
    )
}

/// The Claude Agent SDK, for Python (and its older name, the Claude Code SDK) and Node: its
/// `query()` runs an agent's turns in the SDK's own process, which calls Anthropic's models.
pub fn agent_sdk(library: &str) -> bool {
    matches!(
        library,
        "claude-agent-sdk"
            | "claude-code-sdk"
            | "@anthropic-ai/claude-agent-sdk"
            | "@anthropic-ai/claude-code"
    )
}

/// Whether the scan finds the calls of a lead's library: every library it prices, and of the
/// others those whose clients the catalog lists (groq, mistralai, Vertex AI's endpoints, the
/// Claude Agent SDK, AWS's agent and SageMaker clients, LangChain's other providers). The import
/// of one it does not read stands for a call it cannot find.
pub fn calls_read(library: &str) -> bool {
    !matches!(
        library,
        "cohere"
            | "cohere-ai"
            | "together"
            | "together-ai"
            | "huggingface_hub"
            | "@huggingface/inference"
            | "replicate"
            | "zeroentropy"
            | "sarvamai"
    )
}

/// How the scan reads the libraries the completeness check added that are read as another
/// library's client and not priced: the Claude Agent SDK as Anthropic's (its turns' calls are
/// made by the SDK's process, out of the app's traces), and Bedrock's agent runtime and
/// AgentCore and SageMaker's runtime for Node as Bedrock's commands (hosted agent turns, and an
/// endpoint whose cost is not in tokens).
fn agent_library_read(library: &str) -> Option<LibraryRead> {
    let (family, provider) = match library {
        l if agent_sdk(l) => (Family::Anthropic, "anthropic"),
        "@aws-sdk/client-bedrock-agent-runtime" | "@aws-sdk/client-bedrock-agentcore" => {
            (Family::BedrockCommand, "bedrock")
        }
        "@aws-sdk/client-sagemaker-runtime" => (Family::BedrockCommand, "sagemaker"),
        _ => return None,
    };
    let (_, library, _) = PY_LEADS
        .iter()
        .chain(JS_LEADS.iter())
        .find(|(_, name, _)| *name == library)?;
    Some(LibraryRead {
        family,
        library,
        provider: Some(provider),
        priced: false,
    })
}

/// LangChain's packages, for the framework-provider rule: those that are no provider's (the
/// framework's own, and vector stores and tools), and the providers the audit prices.
struct LcPackages {
    library: &'static str,
    not_providers: &'static [&'static str],
    priced: &'static [&'static str],
}

const LC_PY_PACKAGES: &LcPackages = &LcPackages {
    library: "langchain",
    not_providers: &[
        "core",
        "community",
        "text_splitters",
        "experimental",
        "classic",
        "cli",
        "tests",
        "mcp_adapters",
        "chroma",
        "pinecone",
        "qdrant",
        "postgres",
        "mongodb",
        "elasticsearch",
        "redis",
        "milvus",
        "weaviate",
        "astradb",
        "neo4j",
        "tavily",
        "unstructured",
        "exa",
    ],
    priced: &[
        "openai",
        "anthropic",
        "aws",
        "google_vertexai",
        "google_genai",
    ],
};

const LC_JS_PACKAGES: &LcPackages = &LcPackages {
    library: "@langchain",
    not_providers: &[
        "core",
        "community",
        "textsplitters",
        "langgraph",
        "langgraph-checkpoint",
        "langgraph-sdk",
        "mcp-adapters",
        "pinecone",
        "qdrant",
        "mongodb",
        "redis",
        "weaviate",
        "exa",
        "tavily",
    ],
    priced: &[
        "openai",
        "anthropic",
        "aws",
        "google-vertexai",
        "google-vertexai-web",
        "google-genai",
    ],
};

/// The framework-provider rule: an import of a LangChain provider package (`langchain_mistralai`,
/// `@langchain/cerebras`) is a lead, priced when the audit prices its provider. The framework's
/// own packages fall through to the lead tables.
fn langchain_package(
    module: &str,
    prefix: &str,
    sep: char,
    packages: &LcPackages,
) -> Option<(&'static str, bool)> {
    let package = module.strip_prefix(prefix)?.split(sep).next()?;
    if package.is_empty() || packages.not_providers.contains(&package) {
        return None;
    }
    Some((packages.library, packages.priced.contains(&package)))
}

/// The library an imported module belongs to, and whether the catalog prices it: a lead. boto3
/// is one only in a file that names a Bedrock or SageMaker runtime client or calls a helper that
/// returns a Bedrock client, which the caller checks.
pub fn lead_library(lang: Lang, module: &str) -> Option<(&'static str, bool)> {
    if lang.is_python() {
        // `llama_index.llms.<provider>` and `llama_index.embeddings.<provider>`, not the rest of
        // LlamaIndex.
        for prefix in [
            "llama_index.llms.",
            "llama_index.embeddings.",
            "llama_index.multi_modal_llms.",
        ] {
            if module.starts_with(prefix) && module.len() > prefix.len() {
                return Some(("llama-index", true));
            }
        }
        if let Some(lead) = langchain_package(module, "langchain_", '.', LC_PY_PACKAGES) {
            return Some(lead);
        }
        return PY_LEADS
            .iter()
            .find(|(name, _, _)| module_of(lang, module, name))
            .map(|(_, library, priced)| (*library, *priced));
    }
    if module.starts_with("@ai-sdk/") && module.len() > "@ai-sdk/".len() {
        return Some(("ai", true));
    }
    if let Some(lead) = langchain_package(module, "@langchain/", '/', LC_JS_PACKAGES) {
        return Some(lead);
    }
    // `langchain` itself (its `createAgent` and `initChatModel`), not its other modules.
    if module == "langchain" {
        return Some(("@langchain", true));
    }
    JS_LEADS
        .iter()
        .find(|(name, _, _)| module_of(lang, module, name))
        .map(|(_, library, priced)| (*library, *priced))
}

/// Provider addresses: every part must be in the address's host (with its port). The library is
/// the one the lead tables
/// use, for Python then JavaScript, and whether the catalog prices it.
const URL_LEADS: &[(&[&str], &str, &str, bool)] = &[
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
    (&[":11434"], "ollama", "ollama", false),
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
    (&["api.sarvam.ai"], "sarvamai", "sarvamai", false),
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
/// start of the text (`host:port/path`); never its path, query or anything after it. A text that
/// starts with a bare host (`api.groq.com/v1?next=https://...`, `localhost:11434/v1?...`) is that
/// host; any other text is read from its first `://` (`/api/proxy?target=https://...`).
fn url_host(text: &str) -> String {
    let start = text.trim_start();
    let rest = if starts_with_bare_host(start) {
        start
    } else {
        match text.find("://") {
            Some(at) => &text[at + 3..],
            None => start,
        }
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

/// The providers an OpenAI-style client's base URL names, by the host it ends in (the host itself
/// or a name below it). Each speaks OpenAI's API at that address.
const BASE_URL_HOSTS: &[(&str, &str)] = &[
    ("api.openai.com", "openai"),
    ("openai.azure.com", "azure_openai"),
    ("cognitiveservices.azure.com", "azure_openai"),
    ("services.ai.azure.com", "azure"),
    ("models.ai.azure.com", "azure"),
    ("api.groq.com", "groq"),
    ("api.deepseek.com", "deepseek"),
    ("api.together.xyz", "together"),
    ("api.together.ai", "together"),
    ("openrouter.ai", "openrouter"),
    ("api.mistral.ai", "mistral"),
    ("api.x.ai", "xai"),
    ("api.anthropic.com", "anthropic"),
    ("generativelanguage.googleapis.com", "google"),
    ("api.fireworks.ai", "fireworks"),
    ("api.perplexity.ai", "perplexity"),
    ("api.cohere.com", "cohere"),
    ("api.cohere.ai", "cohere"),
    ("integrate.api.nvidia.com", "nvidia"),
    ("router.huggingface.co", "huggingface"),
    ("api-inference.huggingface.co", "huggingface"),
];

/// The provider an OpenAI-style client's base URL names: one of the table's hosts, `ollama` for
/// Ollama's port (11434), or `self-hosted` for a local or private address (`localhost`, a
/// loopback or private IP, a name with no dot such as a compose service). `None` for any other
/// host, or an address whose host the scan cannot read.
pub fn provider_of_base_url(url: &str) -> Option<&'static str> {
    let host = url_host(&url.to_ascii_lowercase());
    let (name, port) = split_port(&host);
    if port == Some("11434") {
        return Some("ollama");
    }
    if let Some((_, p)) = BASE_URL_HOSTS
        .iter()
        .find(|(h, _)| name == *h || name.ends_with(&format!(".{h}")))
    {
        return Some(p);
    }
    // A substitution (`*`) may stand for any host but the table's.
    (!name.is_empty() && !name.contains('*') && local_host(name)).then_some("self-hosted")
}

/// The host of a base URL as the scan writes it in a provider's label: letters, digits, `.`,
/// `-` and a port, at most 100 characters. `None` when it holds anything else (a substitution).
pub fn base_url_host(url: &str) -> Option<String> {
    let host = address_host(url)?;
    let fine = host.len() <= 100
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    fine.then_some(host)
}

/// The host of an address, lowercased with its port, when it names one: `None` for a piece of
/// text with no host (`/v1`, `:8000`).
pub fn address_host(url: &str) -> Option<String> {
    let host = url_host(&url.to_ascii_lowercase());
    let (name, _) = split_port(&host);
    (!name.is_empty()).then_some(host)
}

/// A host and its port, when it has one: `localhost:1234`, `[::1]:8000`.
fn split_port(host: &str) -> (&str, Option<&str>) {
    if let Some(rest) = host.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((ip, after)) => (ip, after.strip_prefix(':')),
            None => (host, None),
        };
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') => (name, Some(port)),
        _ => (host, None),
    }
}

/// A local or private address: `localhost` (and names below it), a loopback, unspecified or
/// private IPv4 address, IPv6's loopback, Docker's host name, or a name with no dot (a service of
/// a compose file, a machine of the local network).
fn local_host(name: &str) -> bool {
    if name == "localhost" || name.ends_with(".localhost") || name == "host.docker.internal" {
        return true;
    }
    if name == "::1" {
        return true;
    }
    let octets: Vec<u8> = name.split('.').filter_map(|p| p.parse().ok()).collect();
    if octets.len() == 4 && name.split('.').count() == 4 {
        return matches!(
            octets.as_slice(),
            [127, ..] | [0, 0, 0, 0] | [10, ..] | [192, 168, ..] | [169, 254, ..]
        ) || matches!(octets.as_slice(), [172, b, ..] if (16..=31).contains(b));
    }
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// A text that starts with a host and no scheme: `localhost`, an IPv4 address, or
/// `[a-z0-9.-]+` with a `.` and a last label of two letters or more; an optional `:port`, then
/// its end, `/`, `?`, `#` or a space.
fn starts_with_bare_host(text: &str) -> bool {
    let end = text
        .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
        .unwrap_or(text.len());
    let authority = &text[..end];
    let host = match authority.split_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => authority,
    };
    let labels: Vec<&str> = host.split('.').collect();
    let ipv4 = labels.len() == 4
        && labels
            .iter()
            .all(|l| (1..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_digit()));
    let last = labels.last().copied().unwrap_or("");
    let named = host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && last.len() >= 2
        && last.bytes().all(|b| b.is_ascii_alphabetic());
    host == "localhost" || ipv4 || named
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
    /// Whether the audit prices the library's calls.
    pub priced: bool,
}

/// The libraries that wrap others' models: an `--add` entry of one may explain the provider
/// leads of what it wraps.
pub fn framework(family: Family) -> bool {
    matches!(
        family,
        Family::LangChain | Family::LlamaIndex | Family::LiteLlm | Family::Vercel
    )
}

/// How the scan reads a library's calls, by the catalog's library name: for an `--add` entry.
/// A library the catalog names in its leads but does not price is read as an OpenAI-style client
/// (most of them are), its provider fixed and `priced` false.
pub fn library_read(library: &str) -> Option<LibraryRead> {
    if let Some(read) = agent_library_read(library) {
        return Some(read);
    }
    let unpriced = match library {
        "mistralai" | "@mistralai/mistralai" => Some("mistral"),
        "cohere" | "cohere-ai" => Some("cohere"),
        "groq" | "groq-sdk" => Some("groq"),
        "together" | "together-ai" => Some("together"),
        "huggingface_hub" | "@huggingface/inference" => Some("huggingface"),
        "replicate" => Some("replicate"),
        "google-cloud-aiplatform" | "@google-cloud/aiplatform" => Some("vertex"),
        "zeroentropy" => Some("zeroentropy"),
        "sarvamai" => Some("sarvam"),
        _ => None,
    };
    if let Some(provider) = unpriced {
        let (_, library, _) = PY_LEADS
            .iter()
            .chain(JS_LEADS.iter())
            .find(|(_, name, _)| *name == library)?;
        return Some(LibraryRead {
            family: Family::OpenAi,
            library,
            provider: Some(provider),
            priced: false,
        });
    }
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
        "@google/generative-ai" => (
            Family::GenerativeModel,
            "@google/generative-ai",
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
        priced: true,
    })
}

/// The methods the catalog knows reach a model for the library read, as an `--add` entry writes
/// them, sorted: what a `method_unknown` warning lists. Empty for a library it does not price,
/// which takes any method.
pub fn model_methods(read: &LibraryRead) -> Vec<String> {
    if !read.priced {
        return Vec::new();
    }
    let lists: Vec<&[&str]> = match read.family {
        Family::OpenAi => vec![OPENAI_METHODS],
        Family::Anthropic => vec![
            ANTHROPIC_PY_METHODS,
            ANTHROPIC_JS_METHODS,
            ANTHROPIC_LEGACY,
            ANTHROPIC_THREAD_METHODS,
        ],
        Family::Bedrock => vec![
            &BEDROCK_METHODS[..],
            BEDROCK_AGENT_METHODS,
            SAGEMAKER_METHODS,
            AGENTCORE_METHODS,
        ],
        Family::BedrockCommand => vec![
            &BEDROCK_COMMANDS[..],
            BEDROCK_RUNTIME_JS_METHODS,
            &["send"][..],
        ],
        Family::GoogleGenai => vec![GENAI_PY_METHODS, GENAI_JS_METHODS, GENAI_CHAT_METHODS],
        Family::GenerativeModel => {
            let mut lists = vec![
                GEMINI_JS_METHODS,
                GENAI_CHAT_METHODS,
                &[
                    "generate_content",
                    "generate_content_async",
                    "send_message_async",
                    "embed_content",
                    "embed_content_async",
                ][..],
            ];
            lists.extend(VERTEX_MODELS.iter().map(|(_, m)| *m));
            lists
        }
        Family::Ollama => vec![OLLAMA_METHODS],
        Family::LiteLlm => vec![
            LITELLM_FUNCTIONS,
            LITELLM_NAMESPACED,
            LITELLM_ROUTER_METHODS,
        ],
        Family::LangChain => vec![LC_PY_METHODS, LC_JS_METHODS],
        Family::LlamaIndex => vec![LLAMA_METHODS],
        Family::Vercel => vec![VERCEL_FUNCTIONS],
    };
    let mut out: Vec<String> = lists
        .into_iter()
        .flatten()
        .map(|m| m.trim_start_matches('.').to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether `method` (as an `--add` entry writes it, `chat.completions.create`) is one the catalog
/// knows reaches a model for the library: of the family's methods, in Python or JavaScript. For
/// a library it does not price, the catalog holds no list: any method name is taken.
pub fn model_method(read: &LibraryRead, method: &str) -> bool {
    if !read.priced {
        return true;
    }
    let dotted = format!(".{method}");
    let has = |list: &[&str]| list.contains(&dotted.as_str());
    match read.family {
        Family::OpenAi => has(OPENAI_METHODS),
        Family::Anthropic => {
            has(ANTHROPIC_PY_METHODS)
                || has(ANTHROPIC_JS_METHODS)
                || has(ANTHROPIC_LEGACY)
                || has(ANTHROPIC_THREAD_METHODS)
        }
        Family::Bedrock => {
            has(&BEDROCK_METHODS)
                || has(BEDROCK_AGENT_METHODS)
                || has(SAGEMAKER_METHODS)
                || has(AGENTCORE_METHODS)
        }
        Family::BedrockCommand => {
            method == "send"
                || BEDROCK_COMMANDS.contains(&method)
                || has(BEDROCK_RUNTIME_JS_METHODS)
        }
        Family::GoogleGenai => {
            has(GENAI_PY_METHODS) || has(GENAI_JS_METHODS) || has(GENAI_CHAT_METHODS)
        }
        Family::GenerativeModel => {
            has(GEMINI_JS_METHODS)
                || has(GENAI_CHAT_METHODS)
                || VERTEX_MODELS.iter().any(|(_, m)| has(m))
                || matches!(
                    method,
                    "generate_content"
                        | "generate_content_async"
                        | "send_message_async"
                        | "embed_content"
                        | "embed_content_async"
                )
        }
        Family::Ollama => has(OLLAMA_METHODS),
        Family::LiteLlm => {
            LITELLM_FUNCTIONS.contains(&method)
                || LITELLM_NAMESPACED.contains(&method)
                || LITELLM_ROUTER_METHODS.contains(&method)
        }
        Family::LangChain => has(LC_PY_METHODS) || has(LC_JS_METHODS),
        Family::LlamaIndex => has(LLAMA_METHODS),
        Family::Vercel => VERCEL_FUNCTIONS.contains(&method),
    }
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
            assert!(read.priced, "{library}");
            // The method the catalog reads the client's call as is one it knows reaches a model.
            assert!(model_method(&read, &hit.method), "{library} {}", hit.method);
        }
        // A library the leads name but the catalog does not price: read, unpriced, any method.
        let groq = library_read("groq-sdk").unwrap();
        assert_eq!(
            (groq.library, groq.provider, groq.priced),
            ("groq-sdk", Some("groq"), false)
        );
        assert!(model_method(&groq, "audio.transcriptions.create"));
        assert!(library_read("acme-llm").is_none());
        let openai = library_read("openai").unwrap();
        assert!(!model_method(&openai, "files.create"));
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
    fn a_response_view_is_read_as_the_method_it_wraps() {
        let p = "anthropic.Anthropic().beta.messages.with_raw_response.create";
        let hit = classify(Lang::Python, p).unwrap();
        assert_eq!(hit.family, Family::Anthropic);
        assert_eq!(hit.method, "beta.messages.create");
    }

    /// `list`, sorted, is `expected`, sorted: no name missing, none extra.
    fn holds_exactly(list: &[&str], expected: &[&str], name: &str) {
        let mut got: Vec<&str> = list.to_vec();
        got.sort_unstable();
        let mut want: Vec<&str> = expected.to_vec();
        want.sort_unstable();
        let missing: Vec<&&str> = want.iter().filter(|w| !got.contains(w)).collect();
        let extra: Vec<&&str> = got.iter().filter(|g| !want.contains(g)).collect();
        assert!(
            missing.is_empty() && extra.is_empty() && got.len() == want.len(),
            "{name}: missing {missing:?}, extra {extra:?}"
        );
    }

    /// The catalog's completeness test: each list against the model-running calls the installed
    /// package has (the comparison of 9 Dec 2026, at the versions the catalog's header names),
    /// plus the ones of older majors kept for old code. A list that gains or loses a name fails
    /// here until this set is read again from the package.
    #[test]
    fn each_list_holds_its_packages_model_running_calls() {
        holds_exactly(
            ANTHROPIC_PY_METHODS,
            &[
                ".messages.create",
                ".messages.stream",
                ".messages.parse",
                ".messages.batches.create",
                ".beta.messages.create",
                ".beta.messages.stream",
                ".beta.messages.parse",
                ".beta.messages.tool_runner",
                ".beta.messages.batches.create",
                ".beta.sessions.events.send",
                ".beta.sessions.create",
                ".beta.sessions.events.tool_runner",
                ".beta.dreams.create",
                ".beta.deployments.run",
                // anthropic 0.34.
                ".beta.prompt_caching.messages.create",
                ".beta.prompt_caching.messages.stream",
            ],
            "ANTHROPIC_PY_METHODS",
        );
        holds_exactly(
            ANTHROPIC_JS_METHODS,
            &[
                ".messages.create",
                ".messages.stream",
                ".messages.parse",
                ".messages.batches.create",
                ".beta.messages.create",
                ".beta.messages.stream",
                ".beta.messages.parse",
                ".beta.messages.toolRunner",
                ".beta.messages.batches.create",
                ".beta.sessions.events.send",
                ".beta.sessions.create",
                ".beta.sessions.events.toolRunner",
                ".beta.dreams.create",
                ".beta.deployments.run",
            ],
            "ANTHROPIC_JS_METHODS",
        );
        // anthropic 0.x and `@anthropic-ai/sdk` 0.137.
        holds_exactly(
            ANTHROPIC_LEGACY,
            &[".completions.create"],
            "ANTHROPIC_LEGACY",
        );
        holds_exactly(
            ANTHROPIC_THREAD_METHODS,
            &[".send", ".parse", ".stream", ".tool_runner", ".toolRunner"],
            "ANTHROPIC_THREAD_METHODS",
        );
        holds_exactly(
            LC_PY_METHODS,
            &[
                ".invoke",
                ".ainvoke",
                ".batch",
                ".abatch",
                ".batch_as_completed",
                ".abatch_as_completed",
                ".stream",
                ".astream",
                ".stream_events",
                ".astream_events",
                ".astream_log",
                ".transform",
                ".atransform",
                ".generate",
                ".agenerate",
                ".generate_prompt",
                ".agenerate_prompt",
                ".embed_documents",
                ".embed_query",
                ".aembed_documents",
                ".aembed_query",
                // langchain-core 0.3.
                ".predict",
                ".apredict",
                ".predict_messages",
                ".apredict_messages",
            ],
            "LC_PY_METHODS",
        );
        holds_exactly(
            LC_JS_METHODS,
            &[
                ".invoke",
                ".batch",
                ".stream",
                ".streamV2",
                ".streamEvents",
                ".streamLog",
                ".transform",
                ".generate",
                ".generatePrompt",
                ".embedDocuments",
                ".embedQuery",
                // @langchain/core 0.3.
                ".predict",
                ".predictMessages",
            ],
            "LC_JS_METHODS",
        );
        holds_exactly(
            &LC_CHAIN,
            &[
                ".as_structured_llm()",
                ".with_structured_output()",
                ".withStructuredOutput()",
                ".bind_tools()",
                ".bindTools()",
                ".with_retry()",
                ".withRetry()",
                ".with_config()",
                ".withConfig()",
                ".bind()",
                ".with_fallbacks()",
                ".withFallbacks()",
            ],
            "LC_CHAIN",
        );
        holds_exactly(
            LC_CLASSES,
            &[
                "ChatOpenAI",
                "AzureChatOpenAI",
                "ChatAnthropic",
                "ChatBedrock",
                "ChatBedrockConverse",
                "ChatVertexAI",
                "ChatGoogleGenerativeAI",
                "ChatOllama",
                "ChatGroq",
                "ChatMistralAI",
                "ChatCohere",
                "ChatFireworks",
                "ChatTogether",
                "ChatXAI",
                "ChatDeepSeek",
                "OpenAIEmbeddings",
                "AzureOpenAIEmbeddings",
                "BedrockEmbeddings",
                "VertexAIEmbeddings",
                "GoogleGenerativeAIEmbeddings",
                "OllamaEmbeddings",
                "MistralAIEmbeddings",
                "CohereEmbeddings",
                "OpenAI",
                "AzureOpenAI",
                "AnthropicLLM",
                "BedrockLLM",
                "VertexAI",
                "GoogleGenerativeAI",
                "OllamaLLM",
                "Ollama",
                "Fireworks",
                "Together",
                "FireworksEmbeddings",
                "TogetherEmbeddings",
                "ChatAnthropicBedrock",
                "ChatAnthropicMantle",
                "ChatOpenAIMantle",
                "ChatBedrockNovaSonic",
                "SagemakerEndpoint",
                "BedrockRerank",
                "AzureAIChatCompletionsModel",
                "AzureAIAnthropicChatModel",
                "AzureAIOpenAIApiChatModel",
                "ChatCerebras",
                "CohereRerank",
                "FireworksRerank",
                "VertexAIModelGarden",
                "VertexAIImageCaptioning",
                "VertexAIImageCaptioningChat",
                "VertexAIImageEditorChat",
                "VertexAIImageGeneratorChat",
                "VertexAIVisualQnAChat",
                "ChatHuggingFace",
                "HuggingFaceEndpoint",
                "HuggingFaceEndpointEmbeddings",
                "HuggingFacePipeline",
                "HuggingFaceEmbeddings",
                "ChatWatsonx",
                "WatsonxLLM",
                "WatsonxEmbeddings",
                "WatsonxRerank",
                "ChatNVIDIA",
                "ChatNVIDIADynamo",
                "NVIDIA",
                "NVIDIAEmbeddings",
                "NVIDIARerank",
                "ChatOpenRouter",
                "ChatPerplexity",
                "PerplexityEmbeddings",
                "ChatAnthropicMessages",
                "Cohere",
                "ChatGoogle",
                "MistralAI",
                "ChatOpenAICompletions",
                "ChatOpenAIResponses",
                "DallEAPIWrapper",
                "ChatXAIResponses",
            ],
            "LC_CLASSES",
        );
        holds_exactly(
            OPENAI_METHODS,
            &[
                ".realtime.connect",
                ".beta.realtime.connect",
                ".realtime.translations.connect",
                ".realtime.calls.create",
                ".realtime.calls.accept",
                ".live.connect",
                ".live.create",
                ".live.sessions.accept",
                ".live.sessions.fork",
                ".live.forks.connect",
                ".batches.create",
                ".videos.create",
                ".videos.create_and_poll",
                ".videos.remix",
                ".videos.edit",
                ".videos.extend",
                ".decisions.create",
                ".beta.agents.sessions.create",
                ".beta.agents.sessions.events.create",
                ".beta.agents.sessions.stream",
                ".beta.agents.automations.invocations.create",
                ".chat.completions.create",
                ".chat.completions.parse",
                ".chat.completions.stream",
                ".chat.completions.runTools",
                ".beta.chat.completions.parse",
                ".beta.chat.completions.stream",
                ".beta.chat.completions.runTools",
                ".responses.create",
                ".responses.parse",
                ".responses.stream",
                ".responses.connect",
                ".responses.compact",
                ".beta.responses.create",
                ".beta.responses.connect",
                ".beta.responses.compact",
                ".completions.create",
                ".embeddings.create",
                ".beta.threads.runs.create",
                ".beta.threads.runs.create_and_poll",
                ".beta.threads.runs.create_and_stream",
                ".beta.threads.runs.stream",
                ".beta.threads.runs.submit_tool_outputs",
                ".beta.threads.runs.submit_tool_outputs_and_poll",
                ".beta.threads.runs.submit_tool_outputs_stream",
                ".beta.threads.runs.createAndPoll",
                ".beta.threads.runs.createAndStream",
                ".beta.threads.runs.submitToolOutputs",
                ".beta.threads.runs.submitToolOutputsAndPoll",
                ".beta.threads.runs.submitToolOutputsStream",
                ".beta.threads.create_and_run",
                ".beta.threads.create_and_run_poll",
                ".beta.threads.create_and_run_stream",
                ".beta.threads.createAndRun",
                ".beta.threads.createAndRunPoll",
                ".beta.threads.createAndRunStream",
                ".audio.transcriptions.create",
                ".audio.translations.create",
                ".audio.speech.create",
                ".images.generate",
                ".images.edit",
                ".images.create_variation",
                ".images.createVariation",
                ".moderations.create",
            ],
            "OPENAI_METHODS",
        );
        holds_exactly(
            MISTRAL_METHODS,
            &[
                ".chat.complete",
                ".chat.complete_async",
                ".chat.stream",
                ".chat.stream_async",
                ".chat.parse",
                ".chat.parse_async",
                ".chat.parse_stream",
                ".chat.parse_stream_async",
                ".fim.complete",
                ".fim.complete_async",
                ".fim.stream",
                ".fim.stream_async",
                ".agents.complete",
                ".agents.complete_async",
                ".agents.stream",
                ".agents.stream_async",
                ".beta.conversations.start",
                ".beta.conversations.start_stream",
                ".beta.conversations.append",
                ".beta.conversations.append_stream",
                ".beta.conversations.startStream",
                ".beta.conversations.appendStream",
                ".embeddings.create",
                ".embeddings.create_async",
                ".ocr.process",
                ".ocr.process_async",
                ".classifiers.moderate",
                ".classifiers.moderate_chat",
                ".classifiers.moderateChat",
                ".audio.transcriptions.complete",
                ".audio.transcriptions.stream",
                ".beta.conversations.start_async",
                ".beta.conversations.start_stream_async",
                ".beta.conversations.append_async",
                ".beta.conversations.append_stream_async",
                ".beta.conversations.restart",
                ".beta.conversations.restart_async",
                ".beta.conversations.restart_stream",
                ".beta.conversations.restart_stream_async",
                ".beta.conversations.restartStream",
                ".classifiers.moderate_async",
                ".classifiers.moderate_chat_async",
                ".classifiers.classify",
                ".classifiers.classify_async",
                ".classifiers.classify_chat",
                ".classifiers.classify_chat_async",
                ".classifiers.classifyChat",
                ".audio.transcriptions.complete_async",
                ".audio.transcriptions.stream_async",
                ".batch.jobs.create",
                ".batch.jobs.create_async",
                ".responses.create",
                ".responses.create_async",
                ".audio.speech.complete",
                ".audio.speech.complete_async",
                ".beta.conversations.run_async",
                ".beta.conversations.run_stream_async",
                ".audio.sessions.create",
                ".audio.sessions.create_async",
                ".audio.sessions.init",
                ".chat.parseStream",
            ],
            "MISTRAL_METHODS",
        );
        holds_exactly(
            GROQ_METHODS,
            &[
                ".chat.completions.create",
                ".batches.create",
                ".embeddings.create",
                ".audio.transcriptions.create",
                ".audio.translations.create",
                ".audio.speech.create",
            ],
            "GROQ_METHODS",
        );
        holds_exactly(
            &BEDROCK_METHODS,
            &[
                ".invoke_model",
                ".invoke_model_with_response_stream",
                ".invoke_model_with_bidirectional_stream",
                ".converse",
                ".converse_stream",
                ".start_async_invoke",
            ],
            "BEDROCK_METHODS",
        );
        holds_exactly(
            &BEDROCK_COMMANDS,
            &[
                "InvokeModelCommand",
                "InvokeModelWithResponseStreamCommand",
                "ConverseCommand",
                "ConverseStreamCommand",
                "InvokeModelWithBidirectionalStreamCommand",
                "StartAsyncInvokeCommand",
            ],
            "BEDROCK_COMMANDS",
        );
        holds_exactly(
            BEDROCK_AGENT_METHODS,
            &[
                ".invoke_agent",
                ".invoke_inline_agent",
                ".retrieve_and_generate",
                ".retrieve_and_generate_stream",
                ".invoke_flow",
                ".rerank",
                ".optimize_prompt",
                ".agentic_retrieve_stream",
                ".generate_query",
                ".start_flow_execution",
            ],
            "BEDROCK_AGENT_METHODS",
        );
        holds_exactly(
            BEDROCK_AGENT_COMMANDS,
            &[
                "InvokeAgentCommand",
                "InvokeInlineAgentCommand",
                "RetrieveAndGenerateCommand",
                "RetrieveAndGenerateStreamCommand",
                "InvokeFlowCommand",
                "RerankCommand",
                "OptimizePromptCommand",
                "AgenticRetrieveStreamCommand",
                "GenerateQueryCommand",
                "StartFlowExecutionCommand",
            ],
            "BEDROCK_AGENT_COMMANDS",
        );
        holds_exactly(
            SAGEMAKER_METHODS,
            &[
                ".invoke_endpoint",
                ".invoke_endpoint_async",
                ".invoke_endpoint_with_response_stream",
            ],
            "SAGEMAKER_METHODS",
        );
        holds_exactly(
            AGENTCORE_METHODS,
            &[".invoke_agent_runtime"],
            "AGENTCORE_METHODS",
        );
        holds_exactly(
            SAGEMAKER_COMMANDS,
            &[
                "InvokeEndpointCommand",
                "InvokeEndpointAsyncCommand",
                "InvokeEndpointWithResponseStreamCommand",
            ],
            "SAGEMAKER_COMMANDS",
        );
        holds_exactly(
            AGENTCORE_COMMANDS,
            &["InvokeAgentRuntimeCommand"],
            "AGENTCORE_COMMANDS",
        );
        holds_exactly(
            BEDROCK_RUNTIME_JS_METHODS,
            &[
                ".converse",
                ".converseStream",
                ".invokeModel",
                ".invokeModelWithResponseStream",
                ".invokeModelWithBidirectionalStream",
                ".startAsyncInvoke",
            ],
            "BEDROCK_RUNTIME_JS_METHODS",
        );
        holds_exactly(
            BEDROCK_AGENT_JS_METHODS,
            &[
                ".invokeAgent",
                ".invokeInlineAgent",
                ".retrieveAndGenerate",
                ".retrieveAndGenerateStream",
                ".invokeFlow",
                ".rerank",
                ".optimizePrompt",
                ".agenticRetrieveStream",
                ".generateQuery",
                ".startFlowExecution",
            ],
            "BEDROCK_AGENT_JS_METHODS",
        );
        holds_exactly(
            SAGEMAKER_JS_METHODS,
            &[
                ".invokeEndpoint",
                ".invokeEndpointAsync",
                ".invokeEndpointWithResponseStream",
            ],
            "SAGEMAKER_JS_METHODS",
        );
        holds_exactly(
            GENAI_PY_METHODS,
            &[
                ".models.generate_content",
                ".models.generate_content_stream",
                ".models.embed_content",
                ".models.generate_images",
                ".models.generate_videos",
                ".models.edit_image",
                ".models.upscale_image",
                ".models.recontext_image",
                ".models.segment_image",
                ".aio.models.generate_content",
                ".aio.models.generate_content_stream",
                ".aio.models.embed_content",
                ".aio.models.generate_images",
                ".aio.models.generate_videos",
                ".aio.models.edit_image",
                ".aio.models.upscale_image",
                ".aio.models.recontext_image",
                ".aio.models.segment_image",
                ".aio.live.connect",
                ".aio.live.music.connect",
                ".batches.create",
                ".batches.create_embeddings",
                ".aio.batches.create",
                ".aio.batches.create_embeddings",
                ".interactions.create",
                ".aio.interactions.create",
                ".aio.interactions.connect",
                ".decisions.create",
                ".aio.decisions.create",
                ".triggers.run",
            ],
            "GENAI_PY_METHODS",
        );
        holds_exactly(
            GENAI_JS_METHODS,
            &[
                ".models.generateContent",
                ".models.generateContentStream",
                ".models.generateContentWithContinuation",
                ".models.generateContentStreamWithContinuation",
                ".models.embedContent",
                ".models.generateImages",
                ".models.generateVideos",
                ".models.editImage",
                ".models.upscaleImage",
                ".models.recontextImage",
                ".models.segmentImage",
                ".live.connect",
                ".live.music.connect",
                ".batches.create",
                ".batches.createEmbeddings",
                ".interactions.create",
                ".interactions.connect",
                ".decisions.create",
                ".triggers.run",
            ],
            "GENAI_JS_METHODS",
        );
        holds_exactly(
            GEMINI_JS_METHODS,
            &[
                ".generateContent",
                ".generateContentStream",
                ".embedContent",
                ".batchEmbedContents",
            ],
            "GEMINI_JS_METHODS",
        );
        holds_exactly(
            GENAI_CHAT_METHODS,
            &[
                ".send_message",
                ".send_message_stream",
                ".sendMessage",
                ".sendMessageStream",
            ],
            "GENAI_CHAT_METHODS",
        );
        holds_exactly(
            OLLAMA_METHODS,
            &[".chat", ".generate", ".embed", ".embeddings", ".systemone"],
            "OLLAMA_METHODS",
        );
        holds_exactly(
            VERTEX_PREDICT,
            &[
                ".predict",
                ".predict_async",
                ".predict_streaming",
                ".predict_streaming_async",
            ],
            "VERTEX_PREDICT",
        );
        holds_exactly(
            VERTEX_CHAT,
            &[
                ".send_message",
                ".send_message_async",
                ".send_message_streaming",
                ".send_message_streaming_async",
            ],
            "VERTEX_CHAT",
        );
        holds_exactly(
            AIPLATFORM_ENDPOINT_METHODS,
            &[
                ".predict",
                ".predict_async",
                ".raw_predict",
                ".stream_raw_predict",
                ".direct_predict",
                ".direct_predict_async",
                ".direct_raw_predict",
                ".direct_raw_predict_async",
                ".stream_direct_predict",
                ".stream_direct_raw_predict",
                ".invoke",
            ],
            "AIPLATFORM_ENDPOINT_METHODS",
        );
        holds_exactly(
            PREDICTION_PY_METHODS,
            &[
                ".generate_content",
                ".stream_generate_content",
                ".predict",
                ".raw_predict",
                ".stream_raw_predict",
                ".direct_predict",
                ".direct_raw_predict",
                ".stream_direct_predict",
                ".stream_direct_raw_predict",
                ".server_streaming_predict",
                ".streaming_predict",
                ".streaming_raw_predict",
                ".embed_content",
            ],
            "PREDICTION_PY_METHODS",
        );
        holds_exactly(
            PREDICTION_JS_METHODS,
            &[
                ".generateContent",
                ".streamGenerateContent",
                ".predict",
                ".rawPredict",
                ".streamRawPredict",
                ".directPredict",
                ".directRawPredict",
                ".streamDirectPredict",
                ".streamDirectRawPredict",
                ".serverStreamingPredict",
                ".streamingPredict",
                ".streamingRawPredict",
                ".embedContent",
                ".explain",
            ],
            "PREDICTION_JS_METHODS",
        );
        holds_exactly(
            LLAMA_METHODS,
            &[
                ".get_agg_embedding_from_queries",
                ".aget_agg_embedding_from_queries",
                ".chat_with_tools",
                ".achat_with_tools",
                ".stream_chat_with_tools",
                ".astream_chat_with_tools",
                ".predict_and_call",
                ".apredict_and_call",
                ".stream_structured_predict",
                ".astream_structured_predict",
                ".stream",
                ".astream",
                ".get_text_embedding",
                ".get_query_embedding",
                ".get_text_embedding_batch",
                ".aget_text_embedding",
                ".aget_query_embedding",
                ".aget_text_embedding_batch",
                ".complete",
                ".chat",
                ".acomplete",
                ".achat",
                ".stream_complete",
                ".stream_chat",
                ".astream_complete",
                ".astream_chat",
                ".predict",
                ".apredict",
                ".structured_predict",
                ".astructured_predict",
            ],
            "LLAMA_METHODS",
        );
        holds_exactly(
            LITELLM_FUNCTIONS,
            &[
                "completion",
                "acompletion",
                "text_completion",
                "atext_completion",
                "batch_completion",
                "responses",
                "aresponses",
                "embedding",
                "aembedding",
                "transcription",
                "atranscription",
                "speech",
                "aspeech",
                "image_generation",
                "aimage_generation",
                "moderation",
                "amoderation",
                "rerank",
                "arerank",
                "completion_with_retries",
                "acompletion_with_retries",
                "batch_completion_models",
                "batch_completion_models_all_responses",
                "image_edit",
                "aimage_edit",
                "ocr",
                "aocr",
                "anthropic_messages",
                "generate_content",
                "agenerate_content",
                "video_generation",
                "avideo_generation",
                "video_remix",
                "avideo_remix",
                "video_edit",
                "avideo_edit",
                "video_extension",
                "avideo_extension",
                "image_variation",
                "aimage_variation",
                "create_batch",
                "acreate_batch",
                "decisions",
                "adecisions",
                "compact_responses",
                "acompact_responses",
                "extraction",
                "aextraction",
                "query",
                "aquery",
                "systemone",
                "asystemone",
                "adapter_completion",
                "aadapter_completion",
                "aadapter_generate_content",
                "run_thread",
                "arun_thread",
                "run_thread_stream",
                "arun_thread_stream",
                "run_tool_loop",
                "arun_tool_loop",
                "completion_with_fallbacks",
                "async_completion_with_fallbacks",
                "responses_with_retries",
                "aresponses_with_retries",
            ],
            "LITELLM_FUNCTIONS",
        );
        holds_exactly(
            LITELLM_NAMESPACED,
            &[
                "anthropic.messages.create",
                "anthropic.messages.acreate",
                "anthropic.create",
                "anthropic.acreate",
                "interactions.create",
                "interactions.acreate",
                "llm_passthrough_route",
                "allm_passthrough_route",
            ],
            "LITELLM_NAMESPACED",
        );
        holds_exactly(
            LITELLM_ROUTER_METHODS,
            &[
                "completion",
                "acompletion",
                "text_completion",
                "atext_completion",
                "responses",
                "aresponses",
                "embedding",
                "aembedding",
                "atranscription",
                "aspeech",
                "image_generation",
                "aimage_generation",
                "amoderation",
                "arerank",
                "aimage_edit",
                "abatch_completion",
                "abatch_completion_one_model_multiple_requests",
                "abatch_completion_fastest_response",
                "schedule_acompletion",
                "acreate_batch",
                "anthropic_messages",
                "aanthropic_messages",
                "generate_content",
                "agenerate_content",
                "generate_content_stream",
                "agenerate_content_stream",
                "ocr",
                "aocr",
                "video_generation",
                "avideo_generation",
                "video_remix",
                "avideo_remix",
                "video_edit",
                "avideo_edit",
                "video_extension",
                "avideo_extension",
                "acompact_responses",
                "decisions",
                "adecisions",
                "extraction",
                "aextraction",
                "systemone",
                "asystemone",
                "aadapter_completion",
                "aadapter_generate_content",
                "acreate_realtime_transcription_session",
                "arealtime_calls",
                "arealtime_translation_calls",
                "arun_thread",
                "create_interaction",
                "acreate_interaction",
            ],
            "LITELLM_ROUTER_METHODS",
        );
        holds_exactly(
            VERCEL_FUNCTIONS,
            &[
                "generateText",
                "generateObject",
                "streamText",
                "streamObject",
                "embed",
                "embedMany",
                "generateImage",
                "experimental_generateImage",
                "transcribe",
                "experimental_transcribe",
                "generateSpeech",
                "experimental_generateSpeech",
                "rerank",
                "experimental_generateVideo",
                "experimental_startVideo",
                "experimental_streamSpeech",
                "experimental_streamTranscribe",
                "experimental_streamTranslate",
                "streamTranscription",
                "streamSpeechTranslation",
                "experimental_decide",
                "experimental_extract",
                "experimental_evaluate",
                "experimental_startBatch",
                "experimental_streamLanguageModelCall",
                "experimental_streamTextLowMemory",
                "createAgentUIStream",
                "createAgentUIStreamResponse",
                "pipeAgentUIStreamToResponse",
            ],
            "VERCEL_FUNCTIONS",
        );
        holds_exactly(
            VERCEL_AGENTS,
            &["ai.ToolLoopAgent()", "ai.Experimental_Agent()"],
            "VERCEL_AGENTS",
        );
        let realtime: Vec<String> = OPENAI_REALTIME_JS
            .iter()
            .map(|(m, c)| format!("{m}.{c}"))
            .collect();
        let realtime: Vec<&str> = realtime.iter().map(String::as_str).collect();
        holds_exactly(
            &realtime,
            &[
                "openai/realtime/ws.OpenAIRealtimeWS",
                "openai/realtime/websocket.OpenAIRealtimeWebSocket",
                "openai/beta/realtime/ws.OpenAIRealtimeWS",
                "openai/beta/realtime/websocket.OpenAIRealtimeWebSocket",
                "openai/realtime/translations/ws.OpenAIRealtimeTranslationWS",
                "openai/realtime/webrtc.OpenAIRealtimeWebRTC",
                "openai/live/webrtc.OpenAILiveWebRTC",
                "openai/resources/responses/ws.ResponsesWS",
                "openai/resources/beta/responses/ws.ResponsesWS",
                "openai/resources/live/ws.LiveWS",
                "openai/resources/live/forks/ws.ForksWS",
            ],
            "OPENAI_REALTIME_JS",
        );
        let vertex: Vec<&str> = VERTEX_MODELS.iter().map(|(b, _)| *b).collect();
        holds_exactly(
            &vertex,
            &[
                "vertexai.language_models.TextGenerationModel.from_pretrained()",
                "vertexai.language_models.CodeGenerationModel.from_pretrained()",
                "vertexai.language_models.ChatModel.from_pretrained().start_chat()",
                "vertexai.language_models.CodeChatModel.from_pretrained().start_chat()",
                "vertexai.language_models.TextEmbeddingModel.from_pretrained()",
                "vertexai.preview.vision_models.ImageGenerationModel.from_pretrained()",
                "vertexai.vision_models.MultiModalEmbeddingModel.from_pretrained()",
                "vertexai.vision_models.ImageCaptioningModel.from_pretrained()",
                "vertexai.vision_models.ImageQnAModel.from_pretrained()",
            ],
            "VERTEX_MODELS",
        );
        // A Router has none of the module's ten names it lacks.
        for absent in [
            "transcription",
            "speech",
            "moderation",
            "rerank",
            "image_edit",
            "batch_completion",
            "completion_with_retries",
            "acompletion_with_retries",
            "batch_completion_models",
            "batch_completion_models_all_responses",
        ] {
            assert!(!LITELLM_ROUTER_METHODS.contains(&absent), "{absent}");
        }
        // Every LangChain class has a provider.
        for class in LC_CLASSES {
            assert!(langchain_provider(class).is_some(), "{class}");
        }
    }
}
