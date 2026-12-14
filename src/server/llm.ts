export interface LlmEnv {
  AI: Ai;
  WORKERS_AI_MODEL?: string;
  AI_GATEWAY_ID?: string;
}

export const DEFAULT_WORKERS_AI_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseJsonString<T>(rawText: string): T {
  let text = rawText.trim();
  if (!text) {
    throw new Error("Empty text returned from Workers AI");
  }

  // Strip optional markdown code fences if present
  const fenceMatch = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch && fenceMatch[1]) {
    text = fenceMatch[1].trim();
  }

  try {
    return JSON.parse(text) as T;
  } catch {
    // Attempt outer JSON object or array extraction if model emitted leading/trailing prose
    const firstBrace = text.indexOf("{");
    const lastBrace = text.lastIndexOf("}");
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      return JSON.parse(text.slice(firstBrace, lastBrace + 1)) as T;
    }
    throw new Error(`Failed to parse JSON from model text: ${text.slice(0, 200)}`);
  }
}

/**
 * Extracts a structured JSON payload from Workers AI output across all supported
 * envelopes:
 *  - `{ response: { ... }, usage }` (Workers AI JSON Mode parsed object)
 *  - `{ response: "{...}", usage }` (Workers AI JSON string)
 *  - `{ response: "" | null | undefined, tool_calls: [{ arguments }] }` (Llama 3.3 python_tag)
 *  - `{ choices: [{ message: { content } }] }` (OpenAI / AI Gateway format)
 *  - Direct string or direct payload object
 */
export function parseStructuredJson<T>(rawResponse: unknown): T {
  if (typeof rawResponse === "string") {
    return parseJsonString<T>(rawResponse);
  }

  if (rawResponse === null || typeof rawResponse !== "object") {
    throw new Error(`Unexpected Workers AI response payload type: ${typeof rawResponse}`);
  }

  const record = rawResponse as Record<string, unknown>;

  // 1. Standard Workers AI `{ response: ... }` envelope
  if ("response" in record) {
    const inner = record.response;
    if (typeof inner === "string" && inner.trim().length > 0) {
      return parseJsonString<T>(inner);
    }
    if (inner !== null && typeof inner === "object") {
      return inner as T;
    }
  }

  // 2. Llama 3.3 tool_calls fallback when model emits <|python_tag|> structured JSON
  if (Array.isArray(record.tool_calls) && record.tool_calls.length > 0) {
    const firstCall = record.tool_calls[0] as Record<string, unknown> | undefined;
    if (firstCall && firstCall.arguments !== undefined) {
      if (typeof firstCall.arguments === "string") {
        return parseJsonString<T>(firstCall.arguments);
      }
      if (firstCall.arguments !== null && typeof firstCall.arguments === "object") {
        return firstCall.arguments as T;
      }
    }
  }

  // 3. OpenAI-compatible `{ choices: [{ message: { content } }] }` envelope
  if (Array.isArray(record.choices) && record.choices.length > 0) {
    const firstChoice = record.choices[0] as Record<string, unknown> | undefined;
    const msg = firstChoice?.message as Record<string, unknown> | undefined;
    if (typeof msg?.content === "string" && msg.content.trim().length > 0) {
      return parseJsonString<T>(msg.content);
    }
  }

  // 4. Reject empty Workers AI metadata-only envelopes (`{ usage: ... }` with empty/missing response)
  const keys = Object.keys(record);
  const onlyEnvelopeMeta =
    keys.length > 0 &&
    keys.every((k) => k === "response" || k === "usage" || k === "tool_calls");
  if (onlyEnvelopeMeta) {
    throw new Error(
      `Workers AI returned an empty response envelope: ${JSON.stringify(record).slice(0, 240)}`,
    );
  }

  return record as T;
}

export interface StructuredCallOptions<T> {
  env: LlmEnv;
  temperature: number;
  maxTokens?: number;
  schemaName: string;
  schema: Record<string, unknown>;
  systemPrompt: string;
  userPrompt: string;
  validate?: (parsed: T) => T;
}

export async function callWorkersAiJson<T>(opts: StructuredCallOptions<T>): Promise<T> {
  const model = (opts.env.WORKERS_AI_MODEL || DEFAULT_WORKERS_AI_MODEL).trim();
  const gatewayId = (opts.env.AI_GATEWAY_ID || "").trim();
  const runOptions = gatewayId ? { gateway: { id: gatewayId } } : undefined;

  let lastError: unknown = null;

  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const schemaReminder = `\n\nRequired JSON Schema (${opts.schemaName}):\n${JSON.stringify(opts.schema)}\n\nRespond ONLY with a valid JSON instance (NOT the schema definition itself), starting with { and ending with }.`;

      const systemContent =
        attempt === 0
          ? `${opts.systemPrompt}${schemaReminder}`
          : `${opts.systemPrompt}${schemaReminder}\n\nIMPORTANT: Previous attempt failed validation (${
              lastError instanceof Error ? lastError.message : "invalid JSON"
            }). Output a populated JSON object matching every required property.`;

      // Attempt 0: strict Workers AI json_schema mode
      // Attempt 1: Workers AI json_object mode
      // Attempt 2: plain generation + JSON parser fallback (guards against "JSON Mode couldn't be met" on large outputs)
      const responseFormat =
        attempt === 0
          ? { type: "json_schema", json_schema: opts.schema }
          : attempt === 1
            ? { type: "json_object" }
            : undefined;

      const inputs: Record<string, unknown> = {
        messages: [
          { role: "system", content: systemContent },
          { role: "user", content: opts.userPrompt },
        ],
        temperature: opts.temperature,
        max_tokens: opts.maxTokens ?? 3500,
      };
      if (responseFormat) {
        inputs.response_format = responseFormat;
      }

      const raw = await (opts.env.AI as unknown as {
        run: (
          modelName: string,
          payload: Record<string, unknown>,
          options?: Record<string, unknown>,
        ) => Promise<unknown>;
      }).run(model, inputs, runOptions);

      const parsed = parseStructuredJson<T>(raw);
      return opts.validate ? opts.validate(parsed) : parsed;
    } catch (err) {
      lastError = err;
      console.warn(
        `[WorkersAI] ${opts.schemaName} attempt ${attempt + 1}/3 failed:`,
        err instanceof Error ? err.message : String(err),
      );
      if (attempt < 2) {
        await sleep(350 * 2 ** attempt);
      }
    }
  }

  throw new Error(
    `Workers AI (${model}) structured generation failed for ${opts.schemaName}: ${
      lastError instanceof Error ? lastError.message : String(lastError)
    }`,
  );
}
