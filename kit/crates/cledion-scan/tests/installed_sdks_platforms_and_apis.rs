//! The catalog against the real SDK packages (the comparison of 9 Dec 2026):
//! SageMaker's runtime and Bedrock AgentCore (boto3 and Node's commands) with Bedrock's missing
//! calls; Vertex AI's chat sessions, language models and endpoints; the AWS SDK's aggregated
//! clients for Node; the AI SDK's video, audio streams, agent-UI helpers and `streamUI`; OpenAI's
//! newer APIs, its Bedrock client and its 0.x module calls; and litellm's functions, with a Router
//! read by its own list.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(
        root,
        "platforms-and-apis",
        "2026-12-10T00:00:00Z".into(),
        &opts,
        &cx,
    )
    .unwrap()
    .file
}

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

/// The sites of one file: line, library, method, provider and whether it is priced.
fn sites(file: &ScanFile, path: &str) -> Vec<(u32, String, String, String, bool)> {
    file.call_sites
        .iter()
        .filter(|s| s.path == path)
        .map(|s| {
            (
                s.line,
                s.library.clone(),
                s.method.clone(),
                s.provider.clone(),
                s.priced,
            )
        })
        .collect()
}

fn s(
    line: u32,
    library: &str,
    method: &str,
    provider: &str,
    priced: bool,
) -> (u32, String, String, String, bool) {
    (line, library.into(), method.into(), provider.into(), priced)
}

/// The sites of one file without their provider: line, library, method and priced.
fn calls(file: &ScanFile, path: &str) -> Vec<(u32, String, String, bool)> {
    sites(file, path)
        .into_iter()
        .map(|(line, library, method, _, priced)| (line, library, method, priced))
        .collect()
}

fn c(line: u32, library: &str, method: &str, priced: bool) -> (u32, String, String, bool) {
    (line, library.into(), method.into(), priced)
}

/// One file's leads: line, library and state.
fn leads(file: &ScanFile, path: &str) -> Vec<(u32, String, String)> {
    let v = serde_json::to_value(&file.leads).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|l| l["path"] == path)
        .map(|l| {
            (
                l["line"].as_u64().unwrap() as u32,
                l["library"].as_str().unwrap().to_string(),
                l["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn l(line: u32, library: &str, state: &str) -> (u32, String, String) {
    (line, library.into(), state.into())
}

const SAGEMAKER_PY: &str = "import boto3

sm = boto3.client(\"sagemaker-runtime\")
core = boto3.client(\"bedrock-agentcore\")
runtime = boto3.client(\"bedrock-runtime\")


def run(body):
    a = sm.invoke_endpoint(EndpointName=\"e\", Body=body)
    b = sm.invoke_endpoint_with_response_stream(EndpointName=\"e\", Body=body)
    c = core.invoke_agent_runtime(agentRuntimeArn=\"arn\", payload=body)
    d = runtime.invoke_model_with_bidirectional_stream(modelId=\"amazon.nova-sonic-v1:0\")
    return a, b, c, d
";

const ENDPOINT_PY: &str = "import boto3

client = boto3.client(\"sagemaker-runtime\")


def run(body):
    return client.invoke_endpoint_async(EndpointName=\"e\", InputLocation=\"s3://b/k\")
";

const SAGEMAKER_TS: &str = "import { SageMakerRuntimeClient, InvokeEndpointCommand } from \"@aws-sdk/client-sagemaker-runtime\";
import { BedrockAgentCoreClient, InvokeAgentRuntimeCommand } from \"@aws-sdk/client-bedrock-agentcore\";
const sm = new SageMakerRuntimeClient({});
const core = new BedrockAgentCoreClient({});
export async function run(body: Uint8Array) {
  const a = await sm.send(new InvokeEndpointCommand({ EndpointName: \"e\", Body: body }));
  const b = await core.send(new InvokeAgentRuntimeCommand({ agentRuntimeArn: \"arn\", payload: body }));
  return [a, b];
}
";

const AGGREGATED_TS: &str = "import { BedrockRuntime } from \"@aws-sdk/client-bedrock-runtime\";
import { BedrockAgentRuntime } from \"@aws-sdk/client-bedrock-agent-runtime\";
import { SageMakerRuntime } from \"@aws-sdk/client-sagemaker-runtime\";
const bedrock = new BedrockRuntime({ region: \"eu-west-3\" });
const agents = new BedrockAgentRuntime({});
const sm = new SageMakerRuntime({});
export async function run(text: string) {
  const a = await bedrock.converse({ modelId: \"anthropic.claude-haiku-5-5\", messages: [] });
  const b = await agents.invokeAgent({ agentId: \"a\", agentAliasId: \"b\", sessionId: \"s\", inputText: text });
  const c = await sm.invokeEndpoint({ EndpointName: \"e\", Body: text });
  return [a, b, c];
}
";

#[test]
fn sagemaker_agentcore_and_the_aws_node_aggregated_clients_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/sagemaker.py", SAGEMAKER_PY),
            ("app/endpoint.py", ENDPOINT_PY),
            ("web/sagemaker.ts", SAGEMAKER_TS),
            ("web/aggregated.ts", AGGREGATED_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/sagemaker.py"),
        [
            s(9, "boto3", "invoke_endpoint", "sagemaker", false),
            s(
                10,
                "boto3",
                "invoke_endpoint_with_response_stream",
                "sagemaker",
                false
            ),
            s(11, "boto3", "invoke_agent_runtime", "bedrock", false),
            s(
                12,
                "boto3",
                "invoke_model_with_bidirectional_stream",
                "bedrock",
                false
            ),
        ]
    );
    // A file that names SageMaker's runtime, and not Bedrock, still makes a boto3 lead.
    assert_eq!(
        sites(&file, "app/endpoint.py"),
        [s(7, "boto3", "invoke_endpoint_async", "sagemaker", false)]
    );
    assert_eq!(
        leads(&file, "app/endpoint.py"),
        [l(1, "boto3", "explained_by_scan")]
    );
    assert_eq!(
        sites(&file, "web/sagemaker.ts"),
        [
            s(
                6,
                "@aws-sdk/client-sagemaker-runtime",
                "InvokeEndpointCommand",
                "sagemaker",
                false
            ),
            s(
                7,
                "@aws-sdk/client-bedrock-agentcore",
                "InvokeAgentRuntimeCommand",
                "bedrock",
                false
            ),
        ]
    );
    assert_eq!(
        leads(&file, "web/sagemaker.ts"),
        [
            l(1, "@aws-sdk/client-sagemaker-runtime", "explained_by_scan"),
            l(2, "@aws-sdk/client-bedrock-agentcore", "explained_by_scan"),
        ]
    );
    assert_eq!(
        sites(&file, "web/aggregated.ts"),
        [
            s(
                8,
                "@aws-sdk/client-bedrock-runtime",
                "converse",
                "bedrock",
                true
            ),
            s(
                9,
                "@aws-sdk/client-bedrock-agent-runtime",
                "invokeAgent",
                "bedrock",
                false
            ),
            s(
                10,
                "@aws-sdk/client-sagemaker-runtime",
                "invokeEndpoint",
                "sagemaker",
                false
            ),
        ]
    );
}

const VERTEX_PY: &str = "from vertexai.generative_models import GenerativeModel
from vertexai.language_models import TextGenerationModel, ChatModel, TextEmbeddingModel
from google.cloud import aiplatform

model = GenerativeModel(\"gemini-1.5-flash-002\")
text = TextGenerationModel.from_pretrained(\"text-bison@002\")
chat_model = ChatModel.from_pretrained(\"chat-bison@002\")
embedder = TextEmbeddingModel.from_pretrained(\"text-embedding-005\")
endpoint = aiplatform.Endpoint(\"projects/p/locations/l/endpoints/e\")


async def run(q):
    chat = model.start_chat()
    a = await chat.send_message_async(q)
    b = text.predict(q)
    c = chat_model.start_chat().send_message(q)
    d = embedder.get_embeddings([q])
    e = endpoint.predict(instances=[{\"prompt\": q}])
    return a, b, c, d, e
";

#[test]
fn vertex_ai_chats_language_models_and_endpoints_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/vertex.py", VERTEX_PY)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/vertex.py"),
        [
            s(14, "vertexai", "send_message_async", "vertex", true),
            s(15, "vertexai", "predict", "vertex", true),
            s(16, "vertexai", "send_message", "vertex", true),
            s(17, "vertexai", "get_embeddings", "vertex", true),
            s(18, "google-cloud-aiplatform", "predict", "vertex", false),
        ]
    );
}

const UI_TS: &str = "import { createAgentUIStreamResponse, experimental_generateVideo, experimental_streamTranslate } from \"ai\";
import { streamUI } from \"@ai-sdk/rsc\";
import { openai } from \"@ai-sdk/openai\";
export async function run(agent: object, messages: object[]) {
  const a = createAgentUIStreamResponse({ agent, messages });
  const b = await experimental_generateVideo({ model: openai.video(\"sora-2\"), prompt: \"a cat\" });
  const c = await streamUI({ model: openai(\"gpt-4o-mini\"), prompt: \"hi\" });
  const d = experimental_streamTranslate({ model: openai.transcription(\"gpt-4o-transcribe\"), audio: messages });
  return [a, b, c, d];
}
";

#[test]
fn the_ai_sdks_video_audio_streams_agent_ui_and_stream_ui_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/ui.ts", UI_TS)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file, "web/ui.ts"),
        [
            s(5, "ai", "createAgentUIStreamResponse", "unknown", true),
            s(6, "ai", "experimental_generateVideo", "openai", false),
            s(7, "ai", "streamUI", "openai", true),
            s(8, "ai", "experimental_streamTranslate", "openai", false),
        ]
    );
}

const NEWER_PY: &str = "from openai import OpenAI, BedrockOpenAI
import openai

client = OpenAI(timeout=20)
bedrock = BedrockOpenAI()


def run(text):
    a = client.responses.compact(model=\"gpt-5-mini\", input=text)
    b = client.live.connect(model=\"gpt-live\")
    c = client.beta.agents.sessions.create(agent_id=\"a\")
    d = client.videos.extend(video_id=\"v\", seconds=4)
    e = bedrock.chat.completions.create(model=\"openai.gpt-oss-120b\", messages=[])
    f = openai.Completion.acreate(model=\"text-davinci-003\", prompt=text)
    return a, b, c, d, e, f
";

const LIVE_TS: &str = "import { OpenAIRealtimeWebRTC } from \"openai/realtime/webrtc\";
import { LiveWS } from \"openai/resources/live/ws\";
export async function run(client: object) {
  const a = new OpenAIRealtimeWebRTC({ model: \"gpt-realtime\" });
  const b = await LiveWS.create(client, { model: \"gpt-live\" });
  return [a, b];
}
";

#[test]
fn openais_newer_apis_bedrock_client_and_old_module_calls_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/newer.py", NEWER_PY), ("web/live.ts", LIVE_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/newer.py"),
        [
            s(9, "openai", "responses.compact", "openai", true),
            s(10, "openai", "live.connect", "openai", false),
            s(11, "openai", "beta.agents.sessions.create", "openai", false),
            s(12, "openai", "videos.extend", "openai", false),
            s(13, "openai", "chat.completions.create", "bedrock", true),
            s(14, "openai", "Completion.acreate", "openai", true),
        ]
    );
    assert_eq!(
        sites(&file, "web/live.ts"),
        [
            s(4, "openai", "OpenAIRealtimeWebRTC", "openai", false),
            s(5, "openai", "LiveWS.create", "openai", false),
        ]
    );
}

const LITE_PY: &str = "import litellm
from litellm import Router

router = Router(model_list=[])


async def run(text):
    a = litellm.ocr(model=\"mistral/mistral-ocr-latest\", document={})
    b = await litellm.anthropic.messages.acreate(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    c = litellm.completion_with_fallbacks(model=\"gpt-4o-mini\", messages=[], fallbacks=[])
    d = await router.abatch_completion(models=[\"a\"], messages=[])
    e = router.transcription(model=\"whisper\", file=None)
    return a, b, c, d, e
";

#[test]
fn litellms_functions_and_a_routers_own_methods_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/lite.py", LITE_PY)]);
    let file = scan(&root);
    // A Router has no `transcription` (only `atranscription`): line 12 is no call.
    assert_eq!(
        calls(&file, "app/lite.py"),
        [
            c(8, "litellm", "ocr", false),
            c(9, "litellm", "anthropic.messages.acreate", true),
            c(10, "litellm", "completion_with_fallbacks", true),
            c(11, "litellm", "abatch_completion", true),
        ]
    );
}
