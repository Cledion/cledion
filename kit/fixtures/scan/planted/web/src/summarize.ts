// Summarises a support thread into a title and bullets: JSON with two fields.
import { generateObject } from "ai";
import { openai } from "@ai-sdk/openai";
import { z } from "zod";

const Summary = z.object({
  title: z.string(),
  bullets: z.array(z.string()),
});

export async function summarizeThread(thread: string) {
  const { object } = await generateObject({
    model: openai("gpt-5.6-luna"),
    schema: Summary,
    system: "Summarise the support thread for the next agent.",
    prompt: thread,
  });
  return object;
}
