// A test file the scan leaves out unless --include-tests.
import { prioritise } from "./classify";

export async function check() {
  return prioritise("the site is down");
}
