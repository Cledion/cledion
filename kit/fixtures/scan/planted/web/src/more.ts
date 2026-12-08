// Bedrock, Ollama, LangChain and Google from TypeScript.
import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
import { GoogleGenAI } from "@google/genai";
import { ChatOllama } from "@langchain/ollama";
import ollama from "ollama";

const brt = new BedrockRuntimeClient({});

export async function tagRegion(text: string) {
  const out = await brt.send(
    new ConverseCommand({
      modelId: process.env.TAG_MODEL,
      messages: [{ role: "user", content: [{ text }] }],
    }),
  );
  return out.output;
}

export async function shortTitle(text: string) {
  const res = await ollama.chat({
    model: "qwen3.5-4b",
    messages: [{ role: "user", content: text }],
  });
  return res.message.content;
}

const chat = new ChatOllama({ model: "qwen3.5-9b" });

export async function rewrite(text: string) {
  return chat.invoke([
    ["system", "Rewrite in plain words."],
    ["human", text],
  ]);
}

const ai = new GoogleGenAI({});

export async function headline(text: string) {
  const r = await ai.models.generateContent({ model: "gemini-3.8-flash", contents: text });
  return r.text;
}
