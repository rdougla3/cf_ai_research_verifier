import type { AgentNamespace } from "agents";
import type { ResearchWorkflowParams } from "../shared/types";
import type { ResearchAgent } from "./agent";

export interface AppEnv {
  AI: Ai;
  ASSETS: Fetcher;
  ResearchAgent: AgentNamespace<ResearchAgent>;
  RESEARCH_WORKFLOW: Workflow<ResearchWorkflowParams>;
  WORKERS_AI_MODEL?: string;
  AI_GATEWAY_ID?: string;
  TAVILY_API_KEY?: string;
}
