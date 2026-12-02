// New session's model follows the router's default until one is picked by hand (Deyao, 2026-11-17: a form opened
// before Opus 5.5 became the default kept Fable 5.2).
import test from "node:test";
import assert from "node:assert/strict";
import { formModel } from "../src/lib/newsession.ts";

const offered = ["aviary/gemini-4-neon", "aviary/deepseek/deepseek-v4.1-flash-1017", "aviary/z-ai/glm-5.3"];

test("a model the form put there itself follows a new default", () => {
  assert.equal(formModel("aviary/deepseek/deepseek-v4.1-flash-1017", false, offered, "aviary/gemini-4-neon"), "aviary/gemini-4-neon");
});

test("a model picked by hand stays while the harness offers it", () => {
  assert.equal(formModel("aviary/deepseek/deepseek-v4.1-flash-1017", true, offered, "aviary/gemini-4-neon"), "aviary/deepseek/deepseek-v4.1-flash-1017");
  assert.equal(formModel("openrouter/z-ai/glm-5.3", true, offered, "aviary/gemini-4-neon"), "aviary/gemini-4-neon");
});

test("the router's default, not the list's order; the first model when it names none", () => {
  assert.equal(formModel("", false, offered, "aviary/z-ai/glm-5.3"), "aviary/z-ai/glm-5.3");
  assert.equal(formModel("", false, offered, undefined), "aviary/gemini-4-neon");
  assert.equal(formModel("", false, offered, "openrouter/z-ai/glm-5.3"), "aviary/gemini-4-neon");
  assert.equal(formModel("x", false, [], "y"), "");
});
