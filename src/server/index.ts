import { routeAgentRequest } from "agents";
import { ResearchAgent } from "./agent";
import type { AppEnv } from "./env";
import { resolveModelName } from "./verifier";
import { ResearchWorkflow } from "./workflow";

export { ResearchAgent, ResearchWorkflow };

export default {
  async fetch(request: Request, env: AppEnv, _ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/health" && request.method === "GET") {
      return Response.json({
        ok: true,
        service: "cf-ai-research-verifier",
        model: resolveModelName(env),
        aiGatewayEnabled: Boolean((env.AI_GATEWAY_ID || "").trim()),
        connectors: ["nvd", "cisa-kev", "osv", "hn", "wikipedia"],
      });
    }

    const agentResponse = await routeAgentRequest(request, env);
    if (agentResponse) {
      return agentResponse;
    }

    return env.ASSETS.fetch(request);
  },
} satisfies ExportedHandler<AppEnv>;
