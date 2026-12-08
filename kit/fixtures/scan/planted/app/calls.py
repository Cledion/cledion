"""Call summaries through Bedrock."""

import boto3

bedrock = boto3.client("bedrock-runtime", region_name="eu-central-1")


def summarise_call(transcript):
    out = bedrock.converse(
        modelId="anthropic.claude-haiku-5-5-v1:0",
        system=[{"text": "Summarise the call in two lines."}],
        messages=[{"role": "user", "content": [{"text": transcript}]}],
        inferenceConfig={"maxTokens": 200, "temperature": 0},
    )
    return out["output"]["message"]["content"][0]["text"]
