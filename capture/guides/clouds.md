# The cloud providers' own logging

When the company calls models through a cloud provider, the provider can record each call, with
no change to the code. These switches are off by default and record forward only, from the moment
they are on. The records go to the company's own cloud storage and do not pass through the
collector. That store keeps the full prompts and replies, unredacted, for as long as the
company's own retention setting says: setting it is the company's job, and nothing in the kit
enforces it. The kit redacts only what it reads, in its own output; the provider's store, any
export of it and any downloaded copy keep the original text. Check that storage's access and
retention before switching anything on: public
access blocked, encryption at rest on, a deletion rule that matches the company's retention, and
read access only for the people who run the audit. A copy downloaded for the kit holds the
prompts in plain text: keep its folder owner-only (`install -d -m 0700`), and delete it after the
import.

None of this is run by the tests in `capture/`. The pages below were read on 5 Dec 2026.

Bedrock's invocation logs with text delivery on, and Vertex's request-response logs, hold the
prompt and reply of every call they record. When they are given to the kit, it keeps that text,
redacted as below, in its store, which is encrypted with SQLCipher, until `close` deletes the
store, and the key with it unless the key came from `CLEDION_AUDIT_KEY`. In the store, a secret is
replaced only where the kit's patterns find it (card numbers, IBANs, tokens, API keys, connection
strings, private keys, and passwords written as assignments), so a secret in no shape they know
stays. `privacy = "strict"`, the default `init` writes, adds the email addresses and phone numbers
they find. Names and other personal details stay in the store at both levels, and only the test
sets replace names. The user and session ids the kit takes from a log are kept only as keyed
hashes.

The store is not the only place the text is kept. `freeze` writes a test set's cases as plain
JSONL under `testsets/`, with email addresses, phone numbers and the names its rules find replaced
by fakes, and the rest of the text kept as stored. `close` keeps `testsets/`, and those files are
what leaves for the measuring job. `answers/` keeps the measuring job's predictions on those
cases, and `close` keeps it too. `settle queue` writes the cases to settle, their inputs and the
answers to choose from, as plain JSON under `settle/`, and `close` removes them without
overwriting them. `card draft --provider` sends a sample of the stored text, redacted at `strict`
whatever the audit's level, to the model provider the operator picks.

All of this is under `content = "redacted"`, the default `init` writes. Under `content = "none"` in
`audit.toml`, the kit stores no prompt or reply text: a call's instructions, input, tools and
output are left out, and its counts, model, cost, time and status are kept, with a keyed
fingerprint of its input to count repeats. A switch from `"redacted"` to `"none"` clears the text
earlier reads stored, source by source, as the next `read` reads each one; a source it skips or
fails to reach keeps its text, and `read` says how many calls still hold some. The test sets need
that text, so under `"none"` `freeze` refuses and writes nothing, as do `outbox`,
`answers import`, `settle queue`, `settle import`, and `verdict` unless it imports a verdict file.
Under `"none"`, `card draft --provider` sends the provider no prompt or reply text.

`close` does not delete a downloaded copy of the logs: a copy inside the audit folder is only
listed in the deletion record's `left_in_place`, so delete it after the import, as above. With
`CLEDION_AUDIT_KEY`, `close` leaves that key alone, and its overwrite of the store is best effort
on flash storage and copy-on-write file systems, so the company destroys that key itself.

## Amazon Bedrock: model invocation logging

Page: https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html and the
API reference of `LoggingConfig`
(https://docs.aws.amazon.com/bedrock/latest/APIReference/API_LoggingConfig.html).

- **What it records.** Logging is "disabled by default". Once on, it records `Converse`,
  `ConverseStream`, `InvokeModel` and `InvokeModelWithResponseStream`, with request and response
  bodies, for every call in the account and Region.
- **Gaps.** Only calls through the `bedrock-runtime` endpoint are recorded. The same APIs on
  `bedrock-mantle` "are not currently captured". A body over 100 KB is stored as a separate
  object, and the kit then reads that call's counts but not its text.
- **What the kit reads.** The S3 destination: gzipped JSON files under
  `<prefix>/AWSLogs/<account>/BedrockModelInvocationLogs/`, with records of `schemaType`
  `ModelInvocationLog` (`kit/crates/cledion-traces/src/bedrock.rs`).

1. Create an S3 bucket in the same account and Region, with ACLs disabled. Give it the bucket
   policy from the page: principal `bedrock.amazonaws.com`, action `s3:PutObject` on
   `arn:aws:s3:::<bucket>/<prefix>/AWSLogs/<account>/BedrockModelInvocationLogs/*`, and conditions
   `aws:SourceAccount` = the account and `aws:SourceArn` like
   `arn:aws:bedrock:<region>:<account>:*`.
2. Switch logging on, in the console (Bedrock, Settings, Model invocation logging; Text; S3 only)
   or with the CLI:

   ```bash
   aws bedrock put-model-invocation-logging-configuration --region <region> \
     --logging-config '{
       "s3Config": {"bucketName": "<bucket>", "keyPrefix": "<prefix>"},
       "textDataDeliveryEnabled": true,
       "imageDataDeliveryEnabled": false,
       "embeddingDataDeliveryEnabled": false,
       "videoDataDeliveryEnabled": false,
       "audioDataDeliveryEnabled": false
     }'
   aws bedrock get-model-invocation-logging-configuration --region <region>
   ```

3. For the audit, copy the logs to the kit's machine and give it the folder as a Bedrock source:
   `aws s3 sync s3://<bucket>/<prefix>/AWSLogs/ ./bedrock-logs/`.

## Google Vertex AI: request-response logging

Page: https://docs.cloud.google.com/vertex-ai/generative-ai/docs/multimodal/request-response-logging

- **Status.** Preview: "Pre-GA features are available 'as is'". Not tested by us: this section
  follows Google's pages, and no Vertex AI project was switched on for it.
- **What it records.** For Gemini models through `generateContent` and `streamGenerateContent`,
  and Anthropic's Claude through `rawPredict` and `streamRawPredict`, it writes each request and
  response to a BigQuery table, per model. The columns are `full_request`, `full_response`,
  `request_payload`, `response_payload`, `logging_time`, `model`, `api_method`, `metadata` and
  others.
- **Gaps.** A pair over BigQuery's 10 MB row limit is not recorded. Logging can be sampled.
- **What the kit reads.** The table exported as newline-delimited JSON
  (`kit/crates/cledion-traces/src/vertex.rs`).

1. Create a BigQuery dataset for the logs in the project.
2. For each model in use, write `request.json`:

   ```json
   {
     "updateMask": "loggingConfig",
     "publisherModelConfig": {
       "loggingConfig": {
         "enabled": true,
         "samplingRate": 1,
         "bigqueryDestination": {"outputUri": "bq://<project>.<dataset>.<table>"}
       }
     }
   }
   ```

   `samplingRate` 1 records every call. A lower rate makes the kit's counts a share of the calls.
   `updateMask` limits the call to `loggingConfig`: without it, the call replaces the model's
   whole `publisherModelConfig` and clears any other setting in it, such as
   `inferenceEventLoggingConfig` (API reference of `setPublisherModelConfig`, v1beta1).
3. Send it with `setPublisherModelConfig` (v1beta1). `<publisher>` is `google` for Gemini or
   `anthropic` for Claude, and Anthropic models can be configured through REST only:

   ```bash
   curl -X POST -H "Authorization: Bearer $(gcloud auth print-access-token)" \
     -H "Content-Type: application/json; charset=utf-8" -d @request.json \
     "https://<host>/v1beta1/projects/<project>/locations/<location>/publishers/<publisher>/models/<model>:setPublisherModelConfig"
   ```

   `<host>` is `<location>-aiplatform.googleapis.com` for a region such as `us-central1`,
   `aiplatform.<location>.rep.googleapis.com` for the multi-region locations `us` and `eu`, and
   `aiplatform.googleapis.com`, with no prefix, when `<location>` is `global` (the page lists the
   three forms in its section on sharing data with the model's provider). Read it back with
   `GET …/models/<model>:fetchPublisherModelConfig` on the same host.
4. **Do not set `dataSharingEnabledProvider`.** The same page uses it to share logs with the
   model's provider (`ANTHROPIC`), which the audit does not need.
5. For the audit, export the table and give the kit the files as a Vertex source:
   `bq extract --destination_format NEWLINE_DELIMITED_JSON <project>:<dataset>.<table> gs://<bucket>/vertex-*.json`,
   then copy them down with `gcloud storage cp`.

## Azure OpenAI: API Management's LLM logs

Page: https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-llm-logs
(dated 12 Jun 2026).

- **The route.** Microsoft documents prompt and completion logging for traffic through Azure API
  Management. Whether the Azure OpenAI resource's own diagnostic settings carry prompt text was
  not checked.
- **What it records.** Token usage, the model, and optionally the prompts and completions, in the
  Log Analytics table `ApiManagementGatewayLlmLog`. The `RequestMessages` and `ResponseMessages`
  columns hold the messages, and `CorrelationId` joins a request to its response.
- **Gaps.** Messages over 32 KB are split into 32 KB chunks, and a message over 2 MB is not
  recorded.
- **The kit has no reader for this table yet** (a follow-up). Switching message logging on now
  keeps every prompt and completion in the workspace, under its retention, with nothing the kit
  can import. Until the reader exists, instrument the app behind API Management as the Python or
  Node guide says (`openai` with an Azure endpoint is covered by the same instrumentation), and
  leave **Log prompts** and **Log completions** off. The steps are here for when it does.

1. Put the model API behind an API Management instance, if it is not there already.
2. In the instance: Monitoring, Diagnostic settings, Add diagnostic setting. Select **Logs related
   to generative AI gateway**, send them to a Log Analytics workspace, and save.
3. For each API: APIs, the API, Settings, Diagnostic Logs, **Azure Monitor**. Set **Log LLM
   messages** to Enabled, then **Log prompts** and **Log completions** with a size in bytes (the
   page's example is 32768), and save.
