// Drafts an email a person reads: streamed free text.
import Anthropic from "@anthropic-ai/sdk";

const anthropic = new Anthropic();

export async function draftEmail(customer: string, issue: string) {
  const stream = anthropic.messages.stream({
    model: "claude-sonnet-5-5",
    max_tokens: 800,
    system: `Write a warm email to ${customer}.`,
    messages: [{ role: "user", content: issue }],
  });
  return (await stream.finalMessage()).content;
}
