// Starts the planted web app.
import { prioritise } from "./classify";
import { summarizeThread } from "./summarize";

export async function handle(path: string, body: string) {
  if (path === "/priority") {
    return prioritise(body);
  }
  return summarizeThread(body);
}
