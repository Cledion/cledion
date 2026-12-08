// Gives a message a priority: a label out of three.
import OpenAI from "openai";
import { zodResponseFormat } from "openai/helpers/zod";
import { z } from "zod";

const client = new OpenAI({ timeout: 15000 });

const Priority = z.object({
  priority: z.enum(["low", "normal", "urgent"]),
});

export async function prioritise(message: string) {
  const completion = await client.chat.completions.parse({
    model: "gpt-5.6-luna",
    messages: [
      { role: "system", content: "Give the message a priority." },
      { role: "user", content: message },
    ],
    response_format: zodResponseFormat(Priority, "priority"),
  });
  return completion.choices[0].message.parsed;
}
