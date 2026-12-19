// Zetsu OpenCode server plugin (OpenCode 2.x native plugin API).
//
// The plugin is a governed control surface over the real Zetsu runtime:
//   * it discovers the installed Zetsu CLI and probes readiness once at load;
//   * it registers native OpenCode commands and tools;
//   * every command/tool invokes an existing/default Zetsu CLI service path
//     (status, engagement binding, summary, approvals, live request, model
//     assignment, report inspection/export) with a fixed argv (no shell);
//   * engagement-scoped actions require the current OpenCode session to be
//     explicitly bound to that engagement in Zetsu's durable binding table;
//   * execution governance (scope, ROE, program policy, permits, operation-
//     bound approvals, Evidence, kill switch) remains inside Zetsu.

import { ZetsuRuntime } from "./runtime.js";

const PRETTY_JSON_LIMIT = 8000;

// Structured results are never silently truncated. Small objects are pretty
// printed for researcher readability; larger complete responses (for example a
// model-catalogue page or detail lookup) are emitted as compact JSON so the
// entire payload remains valid and machine-readable.
function serializeResult(value) {
  if (typeof value === "string") return value;
  const compact = JSON.stringify(value ?? null);
  if (typeof compact !== "string") return "null";
  const pretty = JSON.stringify(value, null, 2);
  if (compact.length <= PRETTY_JSON_LIMIT && typeof pretty === "string" && pretty.length <= PRETTY_JSON_LIMIT) {
    return pretty;
  }
  return compact;
}

function requireString(value, name) {
  const text = String(value ?? "").trim();
  if (!text) throw new Error(`${name} is required`);
  return text;
}

function stringList(value, name) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Error(`${name} must be an array of strings`);
  return value.map((item) => String(item).trim()).filter(Boolean);
}

function parseJsonText(text, label) {
  const raw = String(text ?? "").trim();
  if (!raw) throw new Error(`${label} requires a JSON object argument`);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new Error(`${label} argument is not valid JSON: ${error.message}`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label} argument must be a JSON object`);
  }
  return parsed;
}

function parseModelsCommandText(text) {
  const raw = String(text ?? "").trim();
  if (!raw) return {};
  if (raw.startsWith("{")) return parseJsonText(raw, "zetsu-models");
  // Plain command text is a convenience search phrase.
  return { search: raw };
}

function parseDomainCommandText(text, label, defaultAction = "") {
  const raw = String(text ?? "").trim();
  if (!raw) {
    if (!defaultAction) throw new Error(`${label} requires a JSON object argument`);
    return { action: defaultAction };
  }
  if (raw.startsWith("{")) return parseJsonText(raw, label);
  return { action: raw.split(/\s+/)[0] };
}

function unwrapResult(result, label) {
  if (result.ok) return result.payload;
  const detail = result.payload && typeof result.payload === "object" ? result.payload : {};
  const error = new Error(result.error || `${label} failed`);
  error.payload = { ...detail, exit_code: result.exitCode };
  if (result.stderr) error.stderr = result.stderr;
  throw error;
}

export default {
  id: "zetsu",
  async setup(ctx) {
    const runtime = new ZetsuRuntime({
      ...(ctx?.options || {}),
      cwd: ctx?.location?.directory || process.cwd(),
    });
    const log = (...args) => {
      try {
        console.error("[zetsu]", ...args);
      } catch {
        // logging must never break plugin setup
      }
    };
    let disposed = false;
    const probe = await runtime.probe();
    try {
      if (typeof ctx?.storage?.set === "function") {
        await ctx.storage.set("zetsu.runtime", {
          ready: probe.ready,
          binary: probe.binary,
          source: probe.source,
          dataDir: probe.dataDir,
          error: probe.error,
          checkedAt: Date.now(),
        });
      }
    } catch {
      // durable plugin storage is optional diagnostics only
    }
    log(
      "runtime probe",
      JSON.stringify({
        ready: probe.ready,
        source: probe.source,
        binary: probe.binary ? "resolved" : "missing",
        dataDir: probe.dataDir,
        error: probe.error || "",
      }),
    );

    async function call(args, { sessionID = "", timeoutMs = 120000 } = {}) {
      return runtime.executeJson(args, { sessionID, timeoutMs });
    }

    async function bindingFor(sessionID) {
      const session = requireString(sessionID, "OpenCode session id");
      const result = await call(["opencode", "session", session], { sessionID: session });
      return unwrapResult(result, "session lookup");
    }

    async function requireBinding(sessionID, engagementID) {
      const session = requireString(sessionID, "OpenCode session id");
      const engagement = requireString(engagementID, "engagement_id");
      const binding = await bindingFor(session);
      if (!binding.bound) {
        throw new Error(
          `OpenCode session ${session} is not bound to an engagement. Run the zetsu-bind command with engagement ${engagement} first.`,
        );
      }
      if (String(binding.engagement_id) !== engagement) {
        throw new Error(
          `OpenCode session ${session} is bound to engagement ${binding.engagement_id}, not ${engagement}; refusing cross-engagement operation.`,
        );
      }
      return binding;
    }

    async function invokeWorkflow(action, payload = {}, sessionID = "", timeoutMs = 120000) {
      const args = [
        "opencode",
        "invoke",
        "--action",
        String(action),
        "--payload",
        JSON.stringify(payload ?? {}),
      ];
      if (sessionID) args.push("--session-id", String(sessionID));
      const result = await call(args, { sessionID: sessionID || "", timeoutMs });
      return unwrapResult(result, action);
    }

    function appendFlag(args, flag, value) {
      if (value === undefined || value === null || String(value).trim() === "") return;
      args.push(flag, String(value));
    }

    function appendRepeated(args, flag, values, name) {
      for (const item of stringList(values, name)) args.push(flag, item);
    }

    function numberValue(value, name, { min = 1, max = 100000 } = {}) {
      if (value === undefined || value === null || value === "") return undefined;
      const parsed = Number(value);
      if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
        throw new Error(`${name} must be an integer between ${min} and ${max}`);
      }
      return parsed;
    }

    async function boundEngagement(sessionID, engagementId) {
      const supplied = String(engagementId ?? "").trim();
      if (supplied) {
        await requireBinding(sessionID, supplied);
        return supplied;
      }
      const binding = await bindingFor(sessionID);
      if (!binding.bound) {
        throw new Error(
          `OpenCode session ${String(sessionID || "")} is not bound to an engagement; bind this session first.`,
        );
      }
      return String(binding.engagement_id);
    }

    async function ensureFindingForEngagement(engagementId, findingId, sessionID) {
      const detail = await invokeWorkflow(
        "finding_detail",
        { finding_id: findingId },
        sessionID,
      );
      const actual = String((detail.finding || {}).engagement_id || "");
      if (actual !== String(engagementId)) {
        throw new Error(
          `finding ${findingId} belongs to engagement ${actual || "unknown"}, not ${engagementId}; refusing cross-engagement operation`,
        );
      }
      return detail;
    }

    async function ensureReportForEngagement(engagementId, reportId, sessionID) {
      const summaryResult = await call(["opencode", "summary", engagementId], { sessionID });
      const summary = unwrapResult(summaryResult, "report lookup");
      if (!(summary.reports || []).some((item) => String(item.report_id) === String(reportId))) {
        throw new Error(`report ${reportId} does not belong to engagement ${engagementId}`);
      }
    }

    const handlers = {
      async status({ sessionID }) {
        const result = await call(["opencode", "status"], {
          sessionID: sessionID || "",
          timeoutMs: 30000,
        });
        const payload = unwrapResult(result, "status");
        return { ...payload, plugin_runtime: runtime.lastProbe };
      },

      async listEngagements({ sessionID }) {
        const result = await call(["engagement", "list"], { sessionID: sessionID || "" });
        return { engagements: unwrapResult(result, "engagement list") };
      },

      async bind({ sessionID, engagement_id }) {
        const session = requireString(sessionID, "OpenCode session id");
        const engagement = requireString(engagement_id, "engagement_id");
        const result = await call(
          ["opencode", "bind", engagement, "--session-id", session],
          { sessionID: session, timeoutMs: 30000 },
        );
        return { session_id: session, ...unwrapResult(result, "session bind") };
      },

      async binding({ sessionID }) {
        return bindingFor(sessionID);
      },

      async summary({ sessionID, engagement_id }) {
        const engagement = requireString(engagement_id, "engagement_id");
        await requireBinding(sessionID, engagement);
        const result = await call(["opencode", "summary", engagement], { sessionID });
        return unwrapResult(result, "engagement summary");
      },

      async approvals({ sessionID, engagement_id }) {
        const engagement = requireString(engagement_id, "engagement_id");
        await requireBinding(sessionID, engagement);
        const result = await call(["opencode", "summary", engagement], { sessionID });
        const summary = unwrapResult(result, "approvals");
        return {
          engagement_id: engagement,
          pending_approvals: summary.pending_approvals || [],
          count: (summary.pending_approvals || []).length,
        };
      },

      async decideApproval({ sessionID, engagement_id, approval_id, decision }) {
        const engagement = requireString(engagement_id, "engagement_id");
        const approval = requireString(approval_id, "approval_id");
        const choice = requireString(decision, "decision").toLowerCase();
        if (!["approve", "reject"].includes(choice)) {
          throw new Error("decision must be 'approve' or 'reject'");
        }
        await requireBinding(sessionID, engagement);
        const summaryResult = await call(["opencode", "summary", engagement], { sessionID });
        const summary = unwrapResult(summaryResult, "approval lookup");
        const pending = summary.pending_approvals || [];
        if (!pending.some((item) => String(item.approval_id) === approval)) {
          throw new Error(
            `approval ${approval} is not pending for the session-bound engagement ${engagement}`,
          );
        }
        const approver = `opencode-${String(sessionID).slice(0, 64)}`;
        const result = await call(
          [
            "approvals",
            choice,
            approval,
            "--approver",
            approver,
          ],
          { sessionID },
        );
        return unwrapResult(result, `approval ${choice}`);
      },

      async liveRequest({ sessionID, ...input }) {
        const engagement = requireString(input.engagement_id, "engagement_id");
        const method = String(input.method || "GET").trim().toUpperCase();
        const url = requireString(input.url, "url");
        const purpose = requireString(input.purpose, "purpose");
        await requireBinding(sessionID, engagement);
        const args = [
          "live",
          "request",
          engagement,
          "--method",
          method,
          "--url",
          url,
          "--purpose",
          purpose,
        ];
        const body = input.body;
        if (body !== undefined && body !== null && String(body) !== "") {
          args.push("--body", String(body));
        }
        const rollbackPlan = String(input.rollback_plan || input.rollbackPlan || "").trim();
        if (rollbackPlan) args.push("--rollback-plan", rollbackPlan);
        const approvalID = String(input.approval_id || input.approvalId || "").trim();
        if (approvalID) args.push("--approval-id", approvalID);
        const headerFile = String(input.header_file || input.headerFile || "").trim();
        if (headerFile) args.push("--header-file", headerFile);
        for (const host of stringList(input.allow_host, "allow_host")) {
          args.push("--allow-host", host);
        }
        if (input.local_lab === true || input.localLab === true) {
          args.push("--local-lab");
        }
        const result = await call(args, { sessionID, timeoutMs: 180000 });
        // A governed refusal/block is a real outcome with a structured payload;
        // return it for researcher visibility rather than disguising it as success.
        if (!result.ok && result.payload && typeof result.payload === "object" && result.payload.status) {
          return { ...result.payload, exit_code: result.exitCode };
        }
        return unwrapResult(result, "live request");
      },

      async models({ sessionID, ...input }) {
        const args = ["opencode", "models"];
        const cursor = String(input.cursor ?? "").trim();
        if (cursor) args.push("--cursor", cursor);
        if (input.limit !== undefined && input.limit !== null && String(input.limit).trim() !== "") {
          const limit = Number(input.limit);
          if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
            throw new Error("limit must be an integer between 1 and 100");
          }
          args.push("--limit", String(limit));
        }
        const provider = String(input.provider ?? "").trim();
        if (provider) args.push("--provider", provider);
        const search = String(input.search ?? "").trim();
        if (search) args.push("--search", search);
        const detail = String(
          input.detail_model ?? input.detailModel ?? input.model ?? "",
        ).trim();
        if (detail) args.push("--detail-model", detail);
        const result = await call(args, { sessionID: sessionID || "" });
        return unwrapResult(result, "models");
      },

      async assignModel({ sessionID, specialist_id, model_id, assigned_by, rationale }) {
        const specialist = requireString(specialist_id, "specialist_id");
        const model = requireString(model_id, "model_id");
        const rationaleText = requireString(rationale, "rationale");
        const actor = String(assigned_by || `opencode-${String(sessionID || "researcher").slice(0, 48)}`).trim();
        const result = await call(
          [
            "opencode",
            "assign-model",
            specialist,
            "--model",
            model,
            "--by",
            actor,
            "--rationale",
            rationaleText,
          ],
          { sessionID: sessionID || "" },
        );
        return unwrapResult(result, "assign model");
      },

      async clearModel({ sessionID, specialist_id, rationale }) {
        const specialist = requireString(specialist_id, "specialist_id");
        const rationaleText = requireString(rationale, "rationale");
        const actor = `opencode-${String(sessionID || "researcher").slice(0, 48)}`;
        const result = await call(
          [
            "opencode",
            "clear-model",
            specialist,
            "--by",
            actor,
            "--rationale",
            rationaleText,
          ],
          { sessionID: sessionID || "" },
        );
        return unwrapResult(result, "clear model");
      },

      async reportShow({ sessionID, engagement_id, report_id }) {
        const engagement = requireString(engagement_id, "engagement_id");
        const report = requireString(report_id, "report_id");
        await requireBinding(sessionID, engagement);
        const summaryResult = await call(["opencode", "summary", engagement], { sessionID });
        const summary = unwrapResult(summaryResult, "report lookup");
        if (!(summary.reports || []).some((item) => String(item.report_id) === report)) {
          throw new Error(`report ${report} does not belong to engagement ${engagement}`);
        }
        const result = await call(["reports", "show", report], { sessionID });
        return unwrapResult(result, "report show");
      },

      async reportExport({ sessionID, engagement_id, report_id, format, output }) {
        const engagement = requireString(engagement_id, "engagement_id");
        const report = requireString(report_id, "report_id");
        const chosen = String(format || "markdown").trim().toLowerCase();
        const allowed = new Set(["markdown", "json", "html", "pdf", "sarif", "csv", "junit"]);
        if (!allowed.has(chosen)) {
          throw new Error(`unsupported report format: ${chosen}`);
        }
        const destination = requireString(output, "output");
        await requireBinding(sessionID, engagement);
        const summaryResult = await call(["opencode", "summary", engagement], { sessionID });
        const summary = unwrapResult(summaryResult, "report lookup");
        if (!(summary.reports || []).some((item) => String(item.report_id) === report)) {
          throw new Error(`report ${report} does not belong to engagement ${engagement}`);
        }
        const result = await call(
          [
            "reports",
            "export",
            report,
            "--format",
            chosen,
            "--output",
            destination,
          ],
          { sessionID, timeoutMs: 60000 },
        );
        return unwrapResult(result, "report export");
      },

      async evidenceView({ sessionID, engagement_id, evidence_id, purpose, max_bytes }) {
        const engagement = requireString(engagement_id, "engagement_id");
        const evidence = requireString(evidence_id, "evidence_id");
        await requireBinding(sessionID, engagement);
        const summaryResult = await call(["opencode", "summary", engagement], { sessionID });
        const summary = unwrapResult(summaryResult, "evidence lookup");
        if (!(summary.evidence || []).some((item) => String(item.evidence_id) === evidence)) {
          throw new Error(`evidence ${evidence} does not belong to engagement ${engagement}`);
        }
        const args = [
          "evidence",
          "view",
          engagement,
          evidence,
          "--principal",
          "local-researcher",
          "--purpose",
          String(purpose || "opencode-plugin-inspection"),
        ];
        if (max_bytes !== undefined && max_bytes !== null && max_bytes !== "") {
          args.push("--max-bytes", String(max_bytes));
        }
        const result = await call(args, { sessionID });
        return unwrapResult(result, "evidence view");
      },

      async engagementManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        const engagement = String(input.engagement_id || "").trim();
        if (action === "config") {
          return invokeWorkflow("engagement_config", { engagement_id: engagement }, sessionID);
        }
        if (action === "validate_scope") {
          return invokeWorkflow("engagement_validate_scope", { engagement_id: engagement }, sessionID);
        }
        if (action === "assets") {
          const id = requireString(engagement, "engagement_id");
          const result = await call(["assets", "rank", id], { sessionID });
          return { engagement_id: id, assets: unwrapResult(result, "assets") };
        }
        if (action === "list") {
          const result = await call(["engagement", "list"], { sessionID });
          return { engagements: unwrapResult(result, "engagement list") };
        }
        if (action === "show") {
          const result = await call(["engagement", "show", requireString(engagement, "engagement_id")], { sessionID });
          return unwrapResult(result, "engagement show");
        }
        if (action === "create") {
          const args = [
            "engagement",
            "create",
            "--name",
            requireString(input.name, "name"),
            "--scope-origin",
            requireString(input.scope_origin, "scope_origin"),
            "--path-prefix",
            String(input.path_prefix || "/"),
            "--source-reference",
            requireString(input.source_reference, "source_reference"),
          ];
          const result = await call(args, { sessionID });
          return unwrapResult(result, "engagement create");
        }
        if (action === "activate") {
          const id = requireString(engagement, "engagement_id");
          const confirmation = requireString(input.confirmation, "confirmation");
          if (confirmation !== `ACTIVATE ${id}`) {
            throw new Error(`confirmation must exactly equal 'ACTIVATE ${id}'`);
          }
          const result = await call(
            ["engagement", "activate", id, "--confirm", confirmation],
            { sessionID },
          );
          return unwrapResult(result, "engagement activate");
        }
        if (["pause", "await_researcher", "resume", "complete"].includes(action)) {
          const id = requireString(engagement, "engagement_id");
          const reason = requireString(input.reason, "reason");
          const cliAction = action === "await_researcher" ? "await-researcher" : action;
          const result = await call(
            ["engagement", cliAction, id, "--reason", reason],
            { sessionID },
          );
          return unwrapResult(result, `engagement ${cliAction}`);
        }
        throw new Error(
          "unknown engagement action; use config/validate_scope/assets/list/show/create/activate/pause/await_researcher/resume/complete",
        );
      },

      async policyManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        if (action === "ingest") {
          const payload = {
            engagement_id: requireString(input.engagement_id, "engagement_id"),
            program_name: requireString(input.program_name, "program_name"),
            source_reference: requireString(input.source_reference, "source_reference"),
          };
          if (input.text !== undefined) payload.text = String(input.text);
          if (input.file !== undefined) payload.file = String(input.file);
          return invokeWorkflow("policy_ingest", payload, sessionID, 180000);
        }
        if (action === "list") {
          return invokeWorkflow(
            "policy_list",
            { engagement_id: String(input.engagement_id || "").trim() || undefined },
            sessionID,
          );
        }
        if (action === "analyze") {
          return invokeWorkflow(
            "policy_analyze",
            {
              policy_id: String(input.policy_id || "").trim() || undefined,
              engagement_id: String(input.engagement_id || "").trim() || undefined,
            },
            sessionID,
          );
        }
        if (action === "show") {
          const result = await call(
            ["program-policy", "show", requireString(input.policy_id, "policy_id")],
            { sessionID },
          );
          return unwrapResult(result, "policy show");
        }
        if (action === "review") {
          const args = [
            "program-policy",
            "review",
            requireString(input.policy_id, "policy_id"),
            "--reviewer",
            requireString(input.reviewer, "reviewer"),
            "--role",
            requireString(input.role, "role"),
            "--rationale",
            requireString(input.rationale, "rationale"),
          ];
          const resolutions = input.resolve;
          if (resolutions !== undefined && resolutions !== null) {
            if (typeof resolutions !== "object" || Array.isArray(resolutions)) {
              throw new Error("resolve must be an object mapping ambiguity text to decision");
            }
            for (const [key, value] of Object.entries(resolutions)) {
              if (!String(key).trim() || !String(value ?? "").trim()) {
                throw new Error("resolve entries require non-empty key and value");
              }
              args.push("--resolve", `${String(key)}=${String(value)}`);
            }
          }
          const result = await call(args, { sessionID });
          return unwrapResult(result, "policy review");
        }
        if (action === "reject") {
          const args = [
            "program-policy",
            "reject",
            requireString(input.policy_id, "policy_id"),
            "--reviewer",
            requireString(input.reviewer, "reviewer"),
            "--rationale",
            requireString(input.rationale, "rationale"),
          ];
          const result = await call(args, { sessionID });
          return unwrapResult(result, "policy reject");
        }
        if (action === "check") {
          const args = [
            "program-policy",
            "check",
            requireString(input.engagement_id, "engagement_id"),
            requireString(input.host, "host"),
            "--method",
            String(input.method || "GET").toUpperCase(),
            "--path",
            String(input.path || "/"),
          ];
          const result = await call(args, { sessionID });
          if (result.payload && typeof result.payload === "object" && "permitted" in result.payload) {
            return { ...result.payload, exit_code: result.exitCode };
          }
          return unwrapResult(result, "policy check");
        }
        throw new Error("unknown policy action; use ingest/list/analyze/show/review/reject/check");
      },

      async sessionIdentityManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        if (action === "profile_inspect") {
          return invokeWorkflow(
            "session_profile_inspect",
            { profile_file: requireString(input.profile_file, "profile_file") },
            sessionID,
          );
        }
        if (action === "header_inspect") {
          return invokeWorkflow(
            "session_header_inspect",
            { header_file: requireString(input.header_file, "header_file") },
            sessionID,
          );
        }
        if (["import_cookies", "list", "register"].includes(action)) {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          if (action === "import_cookies") {
            return invokeWorkflow(
              "session_import",
              {
                engagement_id: engagement,
                origin: requireString(input.origin, "origin"),
                export_path: requireString(input.export_path, "export_path"),
                output_path: requireString(input.output_path, "output_path"),
                label: String(input.label || ""),
              },
              sessionID,
              180000,
            );
          }
          if (action === "list") {
            return invokeWorkflow("session_list", { engagement_id: engagement }, sessionID);
          }
          return invokeWorkflow(
            "session_register",
            {
              engagement_id: engagement,
              label: requireString(input.label, "label"),
              role: String(input.role || "USER"),
              tenant: String(input.tenant || "researcher-supplied"),
              auth_state: String(input.auth_state || "RESEARCHER_SUPPLIED"),
            },
            sessionID,
          );
        }
        throw new Error("unknown session action; use profile_inspect/header_inspect/import_cookies/list/register");
      },

      async campaignManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        if (action === "start") {
          const payload = {
            engagement_id: engagement,
            max_rounds: numberValue(input.max_rounds, "max_rounds", { min: 1, max: 10 }) ?? 3,
            max_actions: numberValue(input.max_actions, "max_actions", { min: 1, max: 50 }) ?? 5,
            total_action_budget:
              numberValue(input.total_action_budget, "total_action_budget", { min: 1, max: 500 }) ?? 15,
          };
          if (input.dedup_key) payload.dedup_key = String(input.dedup_key);
          return invokeWorkflow("campaign_start_background", payload, sessionID, 60000);
        }
        if (action === "recover") {
          return invokeWorkflow("campaign_recover", { engagement_id: engagement }, sessionID);
        }
        if (action === "pending") {
          return invokeWorkflow("campaign_pending", { engagement_id: engagement }, sessionID);
        }
        if (action === "list" || action === "history") {
          const result = await call(["campaign", "list", engagement], { sessionID });
          return { engagement_id: engagement, campaigns: unwrapResult(result, "campaign list") };
        }
        if (action === "status") {
          const result = await call(["campaign", "loop-status", engagement], { sessionID });
          return unwrapResult(result, "campaign status");
        }
        if (action === "show" || action === "decisions") {
          const campaign = requireString(input.campaign_id, "campaign_id");
          const result = await call(["campaign", "show", campaign], { sessionID });
          return unwrapResult(result, "campaign show");
        }
        if (action === "run_round") {
          const args = ["campaign", "run", engagement];
          appendFlag(args, "--max-actions", numberValue(input.max_actions, "max_actions", { min: 1, max: 50 }) ?? 5);
          appendFlag(args, "--round", numberValue(input.round, "round", { min: 1, max: 1000 }));
          const result = await call(args, { sessionID, timeoutMs: 600000 });
          return unwrapResult(result, "campaign run round");
        }
        if (action === "pause") {
          const result = await call(["campaign", "loop-pause", engagement], { sessionID });
          return unwrapResult(result, "campaign pause");
        }
        if (action === "resume") {
          const result = await call(["campaign", "loop-resume", engagement], { sessionID });
          return unwrapResult(result, "campaign resume");
        }
        if (action === "stop") {
          const result = await call(["campaign", "loop-stop", engagement], { sessionID });
          return unwrapResult(result, "campaign stop");
        }
        throw new Error("unknown campaign action; use list/show/status/start/run_round/pause/resume/stop/recover/pending/history/decisions");
      },

      async reconManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        if (action === "live_recon") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = ["live", "recon", engagement];
          appendFlag(args, "--depth", String(input.depth || "STANDARD").toUpperCase());
          appendRepeated(args, "--allow-host", input.allow_host, "allow_host");
          appendFlag(args, "--wordlist-file", input.wordlist_file);
          appendFlag(args, "--session-file", input.session_file);
          appendRepeated(args, "--session-host", input.session_host, "session_host");
          appendFlag(args, "--session-label", input.session_label);
          appendRepeated(args, "--browser-url", input.browser_url, "browser_url");
          if (input.local_lab === true) args.push("--local-lab");
          if (input.browser === true) args.push("--browser");
          const result = await call(args, { sessionID, timeoutMs: 300000 });
          return unwrapResult(result, "live recon");
        }
        if (action === "live_hunt") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = ["live", "hunt", engagement];
          appendFlag(args, "--depth", String(input.depth || "STANDARD").toUpperCase());
          appendRepeated(args, "--allow-host", input.allow_host, "allow_host");
          appendFlag(args, "--wordlist-file", input.wordlist_file);
          appendFlag(args, "--oast-base-url", input.oast_base_url);
          appendFlag(args, "--oast-timeout", input.oast_timeout);
          appendFlag(args, "--session-file", input.session_file);
          appendRepeated(args, "--session-host", input.session_host, "session_host");
          appendFlag(args, "--session-label", input.session_label);
          appendFlag(args, "--session-file-b", input.session_file_b);
          appendRepeated(args, "--session-host-b", input.session_host_b, "session_host_b");
          appendFlag(args, "--session-label-b", input.session_label_b);
          appendFlag(args, "--session-tenant", input.session_tenant);
          appendFlag(args, "--session-tenant-b", input.session_tenant_b);
          appendFlag(args, "--session-profile", input.session_profile);
          appendFlag(args, "--feature-id", input.feature_id);
          appendFlag(args, "--phases", input.phases);
          appendFlag(args, "--max-per-feature", numberValue(input.max_per_feature, "max_per_feature", { min: 1, max: 500 }));
          appendFlag(args, "--max-hypotheses", numberValue(input.max_hypotheses, "max_hypotheses", { min: 1, max: 5000 }));
          appendRepeated(args, "--browser-url", input.browser_url, "browser_url");
          if (input.local_lab === true) args.push("--local-lab");
          if (input.browser === true) args.push("--browser");
          if (input.resume === true) args.push("--resume");
          if (input.draft_reports === true) args.push("--draft-reports");
          const result = await call(args, { sessionID, timeoutMs: 900000 });
          return unwrapResult(result, "live hunt");
        }
        if (action === "import_context") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = [
            "context",
            "import",
            engagement,
            requireString(input.file, "file"),
          ];
          appendFlag(args, "--base-url", input.base_url);
          appendFlag(args, "--label", input.label);
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, "context import");
        }
        if (action === "context_report") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const result = await call(["context", "report", engagement], { sessionID });
          return unwrapResult(result, "context report");
        }
        if (action === "import_evidence") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = [
            "context", "import-evidence", engagement,
            requireString(input.evidence_id, "evidence_id"),
            "--base-url", requireString(input.base_url, "base_url"),
          ];
          appendFlag(args, "--label", input.label);
          appendFlag(args, "--endpoint-path", input.endpoint_path);
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, "context import-evidence");
        }
        if (action === "import_stream") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = [
            "context", "import-stream", engagement,
            requireString(input.session_id, "session_id"),
            "--base-url", requireString(input.base_url, "base_url"),
          ];
          appendFlag(args, "--label", input.label);
          appendFlag(args, "--endpoint-path", input.endpoint_path);
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, "context import-stream");
        }
        if (action === "traffic_analyze") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const result = await call(["traffic", "analyze", engagement], { sessionID });
          return unwrapResult(result, "traffic analyze");
        }
        if (action === "browser") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const payload = {
            engagement_id: engagement,
            url: requireString(input.url, "url"),
            purpose: String(input.label || "researcher-requested bound browser capture"),
          };
          if (input.server) payload.server = String(input.server);
          return invokeWorkflow("browser_capture", payload, sessionID, 180000);
        }
        throw new Error("unknown recon action; use live_recon/live_hunt/import_context/context_report/traffic_analyze/browser");
      },

      async researchState({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        if (action === "reentry_trigger") {
          return invokeWorkflow(
            "research_reentry_trigger",
            {
              engagement_id: engagement,
              reason: String(input.reason || "OpenCode explicit research re-entry trigger"),
              max_features: numberValue(input.max_features, "max_features", { min: 1, max: 25 }) ?? 10,
            },
            sessionID,
            180000,
          );
        }
        if (action === "search") {
          return invokeWorkflow(
            "research_state",
            {
              engagement_id: engagement,
              kind: "search",
              query: requireString(input.query, "query"),
              limit: numberValue(input.limit, "limit", { min: 1, max: 1000 }) ?? 200,
            },
            sessionID,
          );
        }
        const payload = {
          engagement_id: engagement,
          kind: action,
          limit: numberValue(input.limit, "limit", { min: 1, max: 1000 }) ?? 200,
        };
        if (input.entity_id) payload.entity_id = String(input.entity_id);
        return invokeWorkflow("research_state", payload, sessionID);
      },

      async executionManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        if (action === "capabilities") {
          return invokeWorkflow(
            "execution_capabilities",
            {
              browser_configured: input.browser_configured === true,
              oast_configured: input.oast_configured === true,
            },
            sessionID,
          );
        }
        if (action === "verifiers") {
          if (input.engagement_id) await boundEngagement(sessionID, input.engagement_id);
          return invokeWorkflow(
            "execution_verifiers",
            {
              hypothesis_id: String(input.hypothesis_id || "").trim() || undefined,
              subclass_ids: stringList(input.subclass_ids, "subclass_ids"),
            },
            sessionID,
          );
        }
        if (action === "operations_list") {
          const engagement = String(input.engagement_id || "").trim();
          if (engagement) await requireBinding(sessionID, engagement);
          return invokeWorkflow(
            "operations_list",
            {
              engagement_id: engagement || undefined,
              limit: numberValue(input.limit, "limit", { min: 1, max: 500 }) ?? 100,
            },
            sessionID,
          );
        }
        if (action === "operation_show") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const operationId = requireString(input.operation_id, "operation_id");
          const detail = await invokeWorkflow("operation_show", { operation_id: operationId }, sessionID);
          if (String((detail.operation || {}).engagement_id || "") !== engagement) {
            throw new Error(`operation ${operationId} belongs to another engagement`);
          }
          return detail;
        }
        if (action === "recovery") {
          const engagement = String(input.engagement_id || "").trim();
          if (engagement) await requireBinding(sessionID, engagement);
          return invokeWorkflow(
            "recovery_run",
            { engagement_id: engagement || undefined },
            sessionID,
          );
        }
        if (action === "scenario_prepare" || action === "scenario_execute") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const verbose = action === "scenario_prepare" ? "prepare" : "execute";
          const args = [
            "live",
            "scenario",
            verbose,
            engagement,
            "--steps-file",
            requireString(input.steps_file, "steps_file"),
          ];
          if (verbose === "execute") {
            if (input.approvals !== undefined && input.approvals !== null) {
              if (typeof input.approvals !== "object" || Array.isArray(input.approvals)) {
                throw new Error("approvals must be an object mapping step_id to approval_id");
              }
              for (const [stepId, approvalId] of Object.entries(input.approvals)) {
                args.push("--approval", `${String(stepId)}=${String(approvalId)}`);
              }
            }
            appendRepeated(args, "--concurrent", input.concurrent, "concurrent");
            appendFlag(args, "--subclass-id", input.subclass_id);
          }
          const result = await call(args, { sessionID, timeoutMs: 300000 });
          return unwrapResult(result, "scenario");
        }
        if (action === "dom_probe" || action === "flow_probe") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const cliAction = action === "dom_probe" ? "dom-probe" : "flow-probe";
          const args = [
            "live",
            cliAction,
            engagement,
            "--hypothesis-id",
            requireString(input.hypothesis_id, "hypothesis_id"),
            "--attempt-id",
            requireString(input.attempt_id, "attempt_id"),
            "--query-param",
            String(input.query_param || "q"),
          ];
          if (action === "flow_probe") {
            appendFlag(args, "--wait-ms", numberValue(input.wait_ms, "wait_ms", { min: 0, max: 8000 }));
          }
          appendFlag(args, "--server", input.server);
          if (input.local_lab === true) args.push("--local-lab");
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, cliAction);
        }
        if (action === "parser_pair_probe") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const phase = requireString(input.phase, "phase").toLowerCase();
          if (!["prepare", "execute"].includes(phase)) {
            throw new Error("parser_pair_probe phase must be prepare or execute");
          }
          const args = [
            "live",
            "parser-pair-probe",
            phase,
            engagement,
            "--hypothesis-id",
            requireString(input.hypothesis_id, "hypothesis_id"),
            "--attempt-id",
            requireString(input.attempt_id, "attempt_id"),
          ];
          if (phase === "execute") {
            args.push("--approval-id", requireString(input.approval_id, "approval_id"));
          }
          if (input.local_lab === true) args.push("--local-lab");
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, "parser pair probe");
        }
        if (action === "graphql_introspect") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = [
            "live",
            "graphql-introspect",
            engagement,
            "--url",
            requireString(input.url, "url"),
          ];
          appendFlag(args, "--purpose", input.purpose);
          appendFlag(args, "--header-file", input.header_file);
          appendFlag(args, "--rollback-plan", input.rollback_plan);
          appendFlag(args, "--approval-id", input.approval_id);
          appendRepeated(args, "--allow-host", input.allow_host, "allow_host");
          appendFlag(args, "--label", input.label);
          if (input.local_lab === true) args.push("--local-lab");
          if (input.prepare_only === true) args.push("--prepare-only");
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, "graphql introspection");
        }
        if (action === "traffic_replay") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = [
            "traffic",
            "replay",
            engagement,
            "--event-id",
            requireString(input.event_id, "event_id"),
            "--purpose",
            requireString(input.purpose, "purpose"),
          ];
          appendFlag(args, "--method", input.method ? String(input.method).toUpperCase() : "");
          appendFlag(args, "--url", input.url);
          appendFlag(args, "--header-file", input.header_file);
          appendFlag(args, "--body", input.body);
          appendFlag(args, "--body-file", input.body_file);
          appendFlag(args, "--rollback-plan", input.rollback_plan);
          appendFlag(args, "--approval-id", input.approval_id);
          appendRepeated(args, "--allow-host", input.allow_host, "allow_host");
          if (input.local_lab === true) args.push("--local-lab");
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, "traffic replay");
        }
        throw new Error(
          "unknown execution action; use capabilities/verifiers/operations_list/operation_show/recovery/scenario_prepare/scenario_execute/dom_probe/flow_probe/parser_pair_probe/graphql_introspect/traffic_replay",
        );
      },

      async approvalManage({ sessionID, ...input }) {
        const action = requireString(input.action || "list", "action").toLowerCase();
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        if (action === "list" || action === "history") {
          return invokeWorkflow(
            "approval_history",
            {
              engagement_id: engagement,
              state: String(input.state || "").trim() || undefined,
            },
            sessionID,
          );
        }
        if (action === "detail") {
          const approvalId = requireString(input.approval_id, "approval_id");
          const detail = await invokeWorkflow("approval_detail", { approval_id: approvalId }, sessionID);
          if (String((detail.approval || {}).engagement_id || "") !== engagement) {
            throw new Error(`approval ${approvalId} belongs to another engagement`);
          }
          return detail;
        }
        if (action === "decide") {
          const approvalId = requireString(input.approval_id, "approval_id");
          const decision = requireString(input.decision, "decision").toLowerCase();
          if (!["approve", "reject"].includes(decision)) {
            throw new Error("decision must be 'approve' or 'reject'");
          }
          const detail = await invokeWorkflow("approval_detail", { approval_id: approvalId }, sessionID);
          if (String((detail.approval || {}).engagement_id || "") !== engagement) {
            throw new Error(`approval ${approvalId} belongs to another engagement`);
          }
          if (String((detail.approval || {}).state || "") !== "PENDING") {
            throw new Error(`approval ${approvalId} is not pending`);
          }
          const approver = `opencode-${String(sessionID || "researcher").slice(0, 48)}`;
          const result = await call(
            ["approvals", decision, approvalId, "--approver", approver],
            { sessionID },
          );
          return unwrapResult(result, `approval ${decision}`);
        }
        throw new Error("unknown approval action; use list/history/detail/decide");
      },

      async findingManage({ sessionID, ...input }) {
        const action = requireString(input.action || "list", "action").toLowerCase();
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        if (action === "list") {
          return invokeWorkflow(
            "research_state",
            {
              engagement_id: engagement,
              kind: "findings",
              limit: numberValue(input.limit, "limit", { min: 1, max: 1000 }) ?? 200,
            },
            sessionID,
          );
        }
        if (action === "detail") {
          return ensureFindingForEngagement(
            engagement,
            requireString(input.finding_id, "finding_id"),
            sessionID,
          );
        }
        if (action === "critic") {
          const findingId = requireString(input.finding_id, "finding_id");
          await ensureFindingForEngagement(engagement, findingId, sessionID);
          return invokeWorkflow(
            "finding_critic",
            {
              finding_id: findingId,
              evidence_ids: stringList(input.evidence_ids, "evidence_ids"),
              record: input.record === true,
            },
            sessionID,
            180000,
          );
        }
        if (action === "panel") {
          const findingId = requireString(input.finding_id, "finding_id");
          await ensureFindingForEngagement(engagement, findingId, sessionID);
          return invokeWorkflow(
            "finding_panel",
            { finding_id: findingId, record: input.record === true },
            sessionID,
          );
        }
        if (action === "triage_list") {
          const result = await call(["triage", "list", engagement], { sessionID });
          return { engagement_id: engagement, triage: unwrapResult(result, "triage list") };
        }
        if (action === "triage_get") {
          const findingId = requireString(input.finding_id, "finding_id");
          await ensureFindingForEngagement(engagement, findingId, sessionID);
          const result = await call(["triage", "get", findingId], { sessionID });
          return unwrapResult(result, "triage get");
        }
        if (action === "triage_set") {
          const findingId = requireString(input.finding_id, "finding_id");
          await ensureFindingForEngagement(engagement, findingId, sessionID);
          const args = [
            "triage",
            "set",
            findingId,
            "--vector",
            requireString(input.vector, "vector"),
            "--assessor",
            requireString(input.assessor, "assessor"),
          ];
          appendFlag(args, "--rationale", input.rationale);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "triage set");
        }
        if (action === "ask_impact") {
          const findingId = requireString(input.finding_id, "finding_id");
          await ensureFindingForEngagement(engagement, findingId, sessionID);
          const args = [
            "panel",
            "ask-impact",
            findingId,
            requireString(input.question, "question"),
            "--requested-by",
            String(input.requested_by || `opencode-${String(sessionID || "researcher").slice(0, 48)}`),
          ];
          const result = await call(args, { sessionID });
          return unwrapResult(result, "panel ask-impact");
        }
        throw new Error("unknown finding action; use list/detail/critic/panel/ask_impact/triage_list/triage_get/triage_set");
      },

      async reportManage({ sessionID, ...input }) {
        const action = requireString(input.action || "list", "action").toLowerCase();
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        if (action === "list") {
          const result = await call(["reports", "list", engagement], { sessionID });
          return { engagement_id: engagement, reports: unwrapResult(result, "reports list") };
        }
        if (action === "profiles") {
          const result = await call(["reports", "profiles"], { sessionID });
          return { profiles: unwrapResult(result, "report profiles") };
        }
        if (action === "draft") {
          const findingId = requireString(input.finding_id, "finding_id");
          await ensureFindingForEngagement(engagement, findingId, sessionID);
          return invokeWorkflow(
            "report_draft",
            {
              finding_id: findingId,
              profile: String(input.profile || "default"),
              live: input.live !== false,
              target_label: String(input.target_label || ""),
              reference_research: input.reference_research === true,
            },
            sessionID,
            240000,
          );
        }
        if (["show", "revisions", "status", "export"].includes(action)) {
          const reportId = requireString(input.report_id, "report_id");
          await ensureReportForEngagement(engagement, reportId, sessionID);
          if (action === "show") {
            const result = await call(["reports", "show", reportId], { sessionID });
            return unwrapResult(result, "report show");
          }
          if (action === "revisions") {
            const result = await call(["reports", "revisions", reportId], { sessionID });
            return unwrapResult(result, "report revisions");
          }
          if (action === "status") {
            return invokeWorkflow("report_status", { report_id: reportId }, sessionID);
          }
          const format = String(input.format || "markdown").trim().toLowerCase();
          const allowed = new Set(["markdown", "json", "html", "pdf", "sarif", "csv", "junit"]);
          if (!allowed.has(format)) throw new Error(`unsupported report format: ${format}`);
          const output = requireString(input.output, "output");
          const result = await call(
            ["reports", "export", reportId, "--format", format, "--output", output],
            { sessionID, timeoutMs: 60000 },
          );
          return unwrapResult(result, "report export");
        }
        throw new Error("unknown report action; use list/show/profiles/revisions/status/draft/export");
      },

      async dashboardManage({ sessionID, ...input }) {
        const action = requireString(input.action || "open", "action").toLowerCase();
        const payload = { action };
        if (["start", "restart", "url", "open", "recover"].includes(action)) {
          payload.engagement_id = await boundEngagement(sessionID, input.engagement_id);
        } else if (String(input.engagement_id || "").trim()) {
          payload.engagement_id = await boundEngagement(sessionID, input.engagement_id);
        }
        if (input.port !== undefined && input.port !== null && String(input.port).trim() !== "") {
          payload.port = numberValue(input.port, "port", { min: 1, max: 65535 });
        }
        return invokeWorkflow("dashboard", payload, sessionID, 60000);
      },

      async diagnosticsManage({ sessionID, ...input }) {
        const action = requireString(input.action || "doctor", "action").toLowerCase();
        if (action === "runtime_health") {
          const result = await call(["health"], { sessionID, timeoutMs: 60000 });
          return unwrapResult(result, "runtime health");
        }
        let engagement = String(input.engagement_id || "").trim();
        if (engagement) {
          await requireBinding(sessionID, engagement);
        }
        return invokeWorkflow(
          "diagnostics",
          { action, engagement_id: engagement || undefined },
          sessionID,
          180000,
        );
      },

      async programManage({ sessionID, ...input }) {
        const action = requireString(input.action || "discover", "action").toLowerCase();
        const url = requireString(input.url, "url");
        const payload = { url };
        if (input.name) payload.name = String(input.name);
        if (input.use_browser === false) payload.use_browser = false;
        if (input.server) payload.server = String(input.server);
        if (!["extract", "discover"].includes(action)) {
          throw new Error("unknown program action; use extract/discover");
        }
        return invokeWorkflow(`program_${action}`, payload, sessionID, 240000);
      },

      async intelligenceManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        const suppliedEngagement = String(input.engagement_id || "").trim();
        const boundForAction = async () => boundEngagement(sessionID, suppliedEngagement);
        const optionalBinding = async () => {
          if (suppliedEngagement) await requireBinding(sessionID, suppliedEngagement);
          return suppliedEngagement;
        };
        if (action === "public_research") {
          const engagement = await optionalBinding();
          const sourceUrls = stringList(input.source_urls, "source_urls");
          const query = String(input.query || "").trim();
          if (!query && !sourceUrls.length) throw new Error("query or source_urls is required");
          const payload = {
            query,
            source_urls: sourceUrls,
            max_sources: numberValue(input.max_sources, "max_sources", { min: 1, max: 5 }) ?? 5,
            purpose: String(input.purpose || "Primary Agent public web research"),
          };
          if (engagement) payload.engagement_id = engagement;
          return invokeWorkflow("public_research", payload, sessionID, 240000);
        }
        if (["methodology_research", "methodology_hypotheses", "methodology_refine", "blindspot_review", "blindspot_hypotheses"].includes(action)) {
          const engagement = await boundForAction();
          const payload = { engagement_id: engagement };
          if (input.investigation_id) payload.investigation_id = String(input.investigation_id);
          if (input.hypothesis_id) payload.hypothesis_id = String(input.hypothesis_id);
          if (input.vulnerability_class) payload.vulnerability_class = String(input.vulnerability_class);
          if (input.research_question) payload.research_question = String(input.research_question);
          if (input.finding_ids) payload.finding_ids = stringList(input.finding_ids, "finding_ids");
          if (input.external === false) payload.external = false;
          return invokeWorkflow(action, payload, sessionID, 300000);
        }
        if (action === "synthesis_run" || action === "synthesis_list") {
          const engagement = await boundForAction();
          const verb = action === "synthesis_run" ? "run" : "list";
          const result = await call(["synthesis", verb, engagement], { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, `synthesis ${verb}`);
        }
        if (action === "research_needs" || action === "research_proposals") {
          const engagement = await boundForAction();
          const verb = action === "research_needs" ? "needs" : "proposals";
          const result = await call(["research", verb, engagement], { sessionID });
          return unwrapResult(result, `research ${verb}`);
        }
        if (action === "research_sources") {
          await optionalBinding();
          const args = ["research", "sources"];
          appendFlag(args, "--trust", input.trust);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "research sources");
        }
        if (action === "research_register_source") {
          const args = [
            "research", "register-source", requireString(input.name, "name"),
            "--type", requireString(input.source_type, "source_type"),
            "--trust", requireString(input.trust, "trust"),
            "--provenance", requireString(input.provenance, "provenance"),
            "--freshness", requireString(input.freshness, "freshness"),
          ];
          appendFlag(args, "--restrictions", input.restrictions);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "research register source");
        }
        if (action === "research_sanitise") {
          const args = ["research", "sanitise", requireString(input.text, "text")];
          for (const term of stringList(input.deny_terms, "deny_terms")) args.push("--deny-term", term);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "research sanitise");
        }
        if (action === "research_knowledge") {
          const args = ["research", "knowledge"];
          appendFlag(args, "--stage", input.stage ? String(input.stage).toUpperCase() : "");
          const result = await call(args, { sessionID });
          return unwrapResult(result, "research knowledge");
        }
        if (action === "research_record_knowledge") {
          const engagement = await boundForAction();
          const payload = {
            engagement_id: engagement,
            title: requireString(input.title, "title"),
            problem: requireString(input.problem, "problem"),
            root_cause: requireString(input.root_cause, "root_cause"),
            mechanism: requireString(input.mechanism, "mechanism"),
            preconditions: stringList(input.preconditions, "preconditions"),
            evidence_expectations: stringList(input.evidence_expectations, "evidence_expectations"),
            limitations: stringList(input.limitations, "limitations"),
            uncertainty: String(input.uncertainty || ""),
            technique_id: String(input.technique_id || ""),
          };
          if (input.source_id) payload.source_id = String(input.source_id);
          return invokeWorkflow("research_record_knowledge", payload, sessionID);
        }
        if (action === "research_promote") {
          const args = [
            "research", "promote", requireString(input.knowledge_id, "knowledge_id"),
            "--to", requireString(input.to, "to"),
            "--approver", requireString(input.approver, "approver"),
            "--role", requireString(input.role, "role"),
            "--rationale", requireString(input.rationale, "rationale"),
          ];
          const result = await call(args, { sessionID });
          return unwrapResult(result, "research promote");
        }
        if (action === "research_novelty") {
          const args = [
            "research", "novelty", requireString(input.title, "title"),
            "--mechanism", requireString(input.mechanism, "mechanism"),
          ];
          appendFlag(args, "--technique-id", input.technique_id);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "research novelty");
        }
        if (action === "knowledge_search") {
          const engagement = await boundForAction();
          const args = ["knowledge", "search", engagement, requireString(input.query, "query")];
          appendFlag(args, "--layer", input.layer ? String(input.layer).toUpperCase() : "");
          const result = await call(args, { sessionID });
          return unwrapResult(result, "knowledge search");
        }
        if (action === "knowledge_explain") {
          const result = await call(["knowledge", "explain", requireString(input.knowledge_id, "knowledge_id")], { sessionID });
          return unwrapResult(result, "knowledge explain");
        }
        if (action === "knowledge_recommend") {
          const engagement = await boundForAction();
          const args = ["knowledge", "recommend", engagement];
          appendFlag(args, "--investigation", input.investigation_id);
          appendFlag(args, "--hypothesis", input.hypothesis_id);
          appendFlag(args, "--limit", numberValue(input.limit, "limit", { min: 1, max: 100 }));
          const result = await call(args, { sessionID });
          return unwrapResult(result, "knowledge recommend");
        }
        if (action === "playbooks_list" || action === "playbooks_sources") {
          const verb = action === "playbooks_list" ? "list" : "sources";
          const result = await call(["playbooks", verb], { sessionID });
          return unwrapResult(result, `playbooks ${verb}`);
        }
        if (action === "playbooks_show") {
          const args = ["playbooks", "show", requireString(input.playbook_id, "playbook_id")];
          appendFlag(args, "--version", numberValue(input.version, "version", { min: 1, max: 100000 }));
          const result = await call(args, { sessionID });
          return unwrapResult(result, "playbooks show");
        }
        if (action === "playbooks_select" || action === "playbooks_overlay_list") {
          const engagement = await boundForAction();
          const verb = action === "playbooks_select" ? "select" : "overlay-list";
          const args = ["playbooks", verb, engagement];
          if (action === "playbooks_select") {
            appendRepeated(args, "--class-id", input.class_ids, "class_ids");
            appendRepeated(args, "--surface-id", input.surface_ids, "surface_ids");
            appendRepeated(args, "--technology", input.technologies, "technologies");
            appendRepeated(args, "--capability", input.capabilities, "capabilities");
          }
          const result = await call(args, { sessionID });
          return unwrapResult(result, `playbooks ${verb}`);
        }
        if (action === "playbooks_transition") {
          const args = [
            "playbooks", "transition", requireString(input.playbook_id, "playbook_id"),
            String(numberValue(input.version, "version", { min: 1, max: 100000 })),
            requireString(input.target_status, "target_status"),
            "--actor", requireString(input.actor, "actor"),
            "--role", requireString(input.role, "role"),
            "--rationale", requireString(input.rationale, "rationale"),
          ];
          const result = await call(args, { sessionID });
          return unwrapResult(result, "playbooks transition");
        }
        if (["techniques_list", "techniques_coverage"].includes(action)) {
          const verb = action === "techniques_list" ? "list" : "coverage";
          const args = ["techniques", verb];
          if (verb === "list") {
            appendFlag(args, "--class-id", input.class_id);
            appendFlag(args, "--surface-id", input.surface_id);
            if (input.approved_only === true) args.push("--approved-only");
          }
          const result = await call(args, { sessionID });
          return unwrapResult(result, "techniques");
        }
        if (action === "techniques_for_feature") {
          const engagement = await boundForAction();
          const featureId = requireString(input.feature_id, "feature_id");
          const result = await call(["techniques", "for-feature", engagement, featureId], { sessionID });
          return unwrapResult(result, "techniques for feature");
        }
        if (action.startsWith("taxonomy_")) {
          const verb = action.slice("taxonomy_".length);
          if (!["list", "resolve", "classify", "gaps", "propose", "proposals", "decide", "apply"].includes(verb)) {
            throw new Error("unknown taxonomy action");
          }
          if (["classify", "propose"].includes(verb)) await optionalBinding();
          const args = ["taxonomy", verb];
          if (verb === "list") {
            appendFlag(args, "--dimension", input.dimension);
          } else if (verb === "resolve") {
            args.push(requireString(input.entry_id, "entry_id"));
          } else if (verb === "classify") {
            args.push(requireString(input.engagement_id, "engagement_id"));
            args.push(requireString(input.entity_type, "entity_type"));
            args.push(requireString(input.entity_id, "entity_id"));
            args.push(...stringList(input.entry_ids, "entry_ids"));
          } else if (verb === "propose") {
            appendFlag(args, "--engagement-id", input.engagement_id);
          } else if (verb === "proposals") {
            appendFlag(args, "--status", input.status);
          } else if (verb === "decide") {
            args.push(requireString(input.proposal_id, "proposal_id"));
            if (input.approved === true) args.push("--approve");
            if (input.rejected === true) args.push("--reject");
            args.push("--approver", requireString(input.approver, "approver"));
            args.push("--role", requireString(input.role, "role"));
            args.push("--rationale", requireString(input.rationale, "rationale"));
          } else if (verb === "apply") {
            args.push(requireString(input.proposal_id, "proposal_id"));
            args.push("--actor", requireString(input.actor, "actor"));
            args.push("--role", requireString(input.role, "role"));
          }
          const result = await call(args, { sessionID });
          return unwrapResult(result, `taxonomy ${verb}`);
        }
        if (action === "specialists_definitions") {
          return invokeWorkflow("specialist_manage", { action: "definitions" }, sessionID);
        }
        if (action.startsWith("specialists_")) {
          const verb = action.slice("specialists_".length);
          if (verb === "apply_followups") {
            const engagement = await boundForAction();
            return invokeWorkflow("specialist_manage", { action: "apply_followups", engagement_id: engagement }, sessionID, 240000);
          }
          const engagement = await boundForAction();
          const payload = { action: verb, engagement_id: engagement };
          for (const key of ["feature_id", "objective", "assignment_id", "state"]) {
            if (input[key] !== undefined && input[key] !== null && String(input[key]).trim() !== "") payload[key] = String(input[key]);
          }
          if (input.function_classes) payload.function_classes = stringList(input.function_classes, "function_classes");
          if (input.product_ids) payload.product_ids = stringList(input.product_ids, "product_ids");
          return invokeWorkflow("specialist_manage", payload, sessionID, 180000);
        }
        throw new Error(
          "unknown intelligence action; use public_research/methodology_*/blindspot_*/synthesis_*/research_*/knowledge_*/playbooks_*/techniques_*/taxonomy_*/specialists_*"
        );
      },

      async runtimeManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        if (action === "control_status") {
          const result = await call(["control", "status"], { sessionID });
          return unwrapResult(result, "control status");
        }
        if (action === "kill_switch_enable" || action === "kill_switch_disable") {
          const enabled = action === "kill_switch_enable";
          const expected = enabled ? "ENABLE KILL SWITCH" : "DISABLE GLOBAL KILL SWITCH";
          const confirmation = requireString(input.confirmation, "confirmation");
          if (confirmation !== expected) throw new Error(`confirmation must exactly equal '${expected}'`);
          const args = ["control", enabled ? "enable-kill-switch" : "disable-kill-switch",
            "--reason", requireString(input.reason, "reason")];
          if (!enabled) args.push("--confirm", confirmation);
          const result = await call(args, { sessionID });
          return unwrapResult(result, action);
        }
        if (action === "tools_list" || action === "tools_boundary") {
          const verb = action === "tools_list" ? "list" : "boundary";
          const result = await call(["tools", verb], { sessionID });
          return unwrapResult(result, `tools ${verb}`);
        }
        if (action === "auth_accounts" || action === "auth_sessions" || action === "auth_attempts") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const verb = action.split("_")[1];
          const result = await call(["auth", verb, engagement], { sessionID });
          return unwrapResult(result, `auth ${verb}`);
        }
        if (action === "api_rest_matrix" || action === "api_graphql_schema") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const verb = action === "api_rest_matrix" ? "rest-matrix" : "graphql-schema";
          const result = await call(["api", verb, engagement], { sessionID });
          return unwrapResult(result, `api ${verb}`);
        }
        if (action === "sensitive_analyze" || action === "sensitive_list") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const verb = action === "sensitive_analyze" ? "analyze" : "list";
          const result = await call(["sensitive", verb, engagement], { sessionID });
          return unwrapResult(result, `sensitive ${verb}`);
        }
        if (action.startsWith("stateful_")) {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const verb = action.slice("stateful_".length);
          if (!["resources", "events", "files", "jobs"].includes(verb)) throw new Error("unknown stateful action");
          const result = await call(["stateful", verb, engagement], { sessionID });
          return unwrapResult(result, `stateful ${verb}`);
        }
        if (action === "effect_classify") {
          const args = ["effect", "classify", requireString(input.method, "method")];
          appendFlag(args, "--resource", input.resource);
          appendFlag(args, "--intent", input.intent);
          appendFlag(args, "--rollback-plan", input.rollback_plan);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "effect classify");
        }
        if (action === "effect_history") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const result = await call(["effect", "history", engagement], { sessionID });
          return unwrapResult(result, "effect history");
        }
        if (action === "evidence_export") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = ["evidence", "export", engagement,
            "--output", requireString(input.output, "output"),
            "--principal", String(input.principal || `opencode-${String(sessionID || "researcher").slice(0, 48)}`)];
          const result = await call(args, { sessionID, timeoutMs: 120000 });
          return unwrapResult(result, "evidence export");
        }
        if (action === "capability_matrix" || action === "vulnerability_coverage") {
          const args = [action === "capability_matrix" ? "capability" : "vulnerability-coverage", action === "capability_matrix" ? "matrix" : undefined].filter(Boolean);
          if (action === "capability_matrix") appendFlag(args, "--family", input.family);
          const result = await call(args, { sessionID, timeoutMs: 180000 });
          return unwrapResult(result, action);
        }
        if (action === "dashboard_summary" || action === "dashboard_export") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          if (action === "dashboard_export") {
            const result = await call(["dashboard", "export", engagement, "--output", requireString(input.output, "output")], { sessionID, timeoutMs: 120000 });
            return unwrapResult(result, "dashboard export");
          }
          const result = await call(["dashboard", "summary", engagement], { sessionID });
          return unwrapResult(result, "dashboard summary");
        }
        if (action === "search" || action === "relationships") {
          const engagement = await boundEngagement(sessionID, input.engagement_id);
          const args = action === "search"
            ? ["search", engagement, requireString(input.query, "query")]
            : ["relationships", engagement];
          if (action === "relationships") appendFlag(args, "--entity-id", input.entity_id);
          const result = await call(args, { sessionID });
          return unwrapResult(result, action);
        }
        if (action.startsWith("coverage_registry_")) {
          const verb = action.slice("coverage_registry_".length);
          if (!["list", "show", "links", "update"].includes(verb)) throw new Error("unknown coverage_registry action");
          const args = ["coverage-registry", verb];
          if (verb === "show") args.push(requireString(input.subclass_id, "subclass_id"));
          if (verb === "links") {
            const engagement = await boundEngagement(sessionID, input.engagement_id);
            args.push(engagement, requireString(input.subclass_id, "subclass_id"));
          }
          if (verb === "update") {
            args.push(requireString(input.subclass_id, "subclass_id"), requireString(input.capability, "capability"), requireString(input.status, "status"),
              "--provenance", requireString(input.provenance, "provenance"), "--rationale", requireString(input.rationale, "rationale"));
            appendFlag(args, "--actor", input.actor);
          }
          const result = await call(args, { sessionID });
          return unwrapResult(result, `coverage-registry ${verb}`);
        }
        const boundActions = new Set([
          "events", "coverage", "handoff_list", "handoff_researcher",
          "checkpoints_create", "checkpoints_list", "notifications_list", "notifications_ack",
          "scheduler_status", "scheduler_cancel",
        ]);
        if (!boundActions.has(action)) {
          throw new Error(
            "unknown runtime action; use events/coverage/coverage_registry_*/handoff_*/checkpoints_*/notifications_*/scheduler_*/control_status/kill_switch_*/tools_*/auth_*/api_*/sensitive_*/stateful_*/effect_*/evidence_export/capability_matrix/dashboard_*/search/relationships"
          );
        }
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        if (action === "events") {
          const result = await call(["events", "list", engagement], { sessionID });
          return unwrapResult(result, "events list");
        }
        if (action === "coverage") {
          const result = await call(["coverage", engagement], { sessionID });
          return unwrapResult(result, "coverage");
        }
        if (action === "handoff_list" || action === "handoff_researcher") {
          const verb = action === "handoff_list" ? "list" : "researcher";
          const result = await call(["handoff", verb, engagement], { sessionID });
          return unwrapResult(result, `handoff ${verb}`);
        }
        if (action.startsWith("mailbox_")) {
          const verb = action.slice("mailbox_".length);
          const result = await call(["mailbox", verb, engagement], { sessionID });
          return unwrapResult(result, `mailbox ${verb}`);
        }
        if (action === "oast_issue") {
          const args = ["oast", "issue", engagement];
          appendFlag(args, "--label", input.label);
          appendFlag(args, "--ttl-seconds", numberValue(input.ttl_seconds, "ttl_seconds", { min: 1, max: 86400 }));
          appendFlag(args, "--base-url", input.base_url);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "oast issue");
        }
        if (action === "oast_callbacks") {
          const args = ["oast", "callbacks", engagement];
          appendFlag(args, "--token-id", input.token_id);
          const result = await call(args, { sessionID });
          return unwrapResult(result, "oast callbacks");
        }
        if (action === "oast_tokens") {
          const result = await call(["oast", "tokens", engagement], { sessionID });
          return unwrapResult(result, "oast tokens");
        }
        if (action === "checkpoints_create" || action === "checkpoints_list") {
          const verb = action === "checkpoints_create" ? "create" : "list";
          const result = await call(["checkpoints", verb, engagement], { sessionID });
          return unwrapResult(result, `checkpoints ${verb}`);
        }
        if (action === "checkpoints_inspect") {
          const result = await call(["checkpoints", "inspect", requireString(input.checkpoint_id, "checkpoint_id")], { sessionID });
          return unwrapResult(result, "checkpoints inspect");
        }
        if (action === "notifications_list") {
          const args = ["notifications", "list", engagement];
          if (input.unacknowledged_only === true) args.push("--unacknowledged");
          const result = await call(args, { sessionID });
          return unwrapResult(result, "notifications list");
        }
        if (action === "notifications_ack") {
          const args = ["notifications", "ack", requireString(input.notification_id, "notification_id"), "--by", String(input.by || `opencode-${String(sessionID || "researcher").slice(0, 48)}`)];
          const result = await call(args, { sessionID });
          return unwrapResult(result, "notifications ack");
        }
        if (action === "scheduler_status") {
          const result = await call(["scheduler", "status", engagement], { sessionID });
          return unwrapResult(result, "scheduler status");
        }
        const args = ["scheduler", "cancel", requireString(input.job_id, "job_id"),
          "--by", String(input.by || `opencode-${String(sessionID || "researcher").slice(0, 48)}`),
          "--reason", requireString(input.reason, "reason")];
        const result = await call(args, { sessionID });
        return unwrapResult(result, "scheduler cancel");
      },

      async researcherManage({ sessionID, ...input }) {
        const action = requireString(input.action, "action").toLowerCase();
        const engagement = await boundEngagement(sessionID, input.engagement_id);
        const payload = { action, engagement_id: engagement };
        const copy = [
          "action_id", "claim", "confidence", "rationale", "reason", "hypothesis_id",
          "title", "objection_id", "resolution", "knowledge_id",
          "decision", "investigation_id", "command", "dedup_key",
          "researcher_session_id", "tool_name",
        ];
        for (const key of copy) {
          if (input[key] !== undefined && input[key] !== null && String(input[key]).trim() !== "") payload[key] = input[key];
        }
        for (const key of ["evidence_ids", "hypothesis_ids", "children"]) {
          if (input[key] !== undefined) payload[key] = input[key];
        }
        if (input.claim_scope !== undefined && input.claim_scope !== null) {
          if (typeof input.claim_scope !== "object" || Array.isArray(input.claim_scope)) {
            throw new Error("claim_scope must be a JSON object");
          }
          payload.claim_scope = input.claim_scope;
        }
        if (input.arguments && typeof input.arguments === "object" && !Array.isArray(input.arguments)) payload.arguments = input.arguments;
        return invokeWorkflow("researcher_manage", payload, sessionID, 240000);
      },
    };

    async function runHandler(name, input) {
      try {
        const result = await handlers[name](input);
        return { ok: true, result };
      } catch (error) {
        return {
          ok: false,
          error: String(error?.message || error),
          payload: error?.payload || null,
        };
      }
    }

    async function emitResult(sessionID, label, outcome) {
      const description = outcome.ok ? `Zetsu ${label} result` : `Zetsu ${label} error`;
      const text = outcome.ok
        ? `Zetsu ${label} result:\n${serializeResult(outcome.result)}`
        : `Zetsu ${label} error:\n${serializeResult({ error: outcome.error, ...(outcome.payload || {}) })}`;
      if (typeof ctx?.session?.synthetic === "function" && sessionID) {
        try {
          await ctx.session.synthetic({
            sessionID,
            text,
            description,
            resume: false,
          });
        } catch (error) {
          log("could not deliver command result to session", String(error?.message || error));
        }
      }
      return outcome;
    }

    async function runCommandHandler(sessionID, label, handlerName, inputFactory) {
      try {
        const input = { ...(inputFactory ? inputFactory() : {}), sessionID };
        const outcome = await runHandler(handlerName, input);
        await emitResult(sessionID, label, outcome);
      } catch (error) {
        await emitResult(sessionID, label, {
          ok: false,
          error: String(error?.message || error),
        });
      }
    }

    if (typeof ctx?.command?.transform === "function") {
      await ctx.command.transform((editor) => {
        editor.add({
          name: "zetsu-status",
          description: "Check Zetsu runtime health, live gate, engagements and OpenCode host session binding",
          execute: async ({ sessionID }) => {
            await runCommandHandler(sessionID, "status", "status");
          },
        });
        editor.add({
          name: "zetsu-bind",
          description: "Bind this OpenCode session to an engagement: /zetsu-bind <engagement-id>",
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "bind", "bind", () => ({
              engagement_id: String(prompt?.text || "").trim(),
            }));
          },
        });
        editor.add({
          name: "zetsu-summary",
          description: "Show engagement context, findings, evidence, pending approvals and reports",
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "summary", "summary", () => ({
              engagement_id: String(prompt?.text || "").trim(),
            }));
          },
        });
        editor.add({
          name: "zetsu-approvals",
          description: "List pending researcher approvals for the bound engagement",
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "approvals", "approvals", () => ({
              engagement_id: String(prompt?.text || "").trim(),
            }));
          },
        });
        editor.add({
          name: "zetsu-decide-approval",
          description:
            'Approve or reject a pending operation: /zetsu-decide-approval {"engagement_id":"...","approval_id":"...","decision":"approve|reject"}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "approval decision",
              "decideApproval",
              () => parseJsonText(prompt?.text, "zetsu-decide-approval"),
            );
          },
        });
        editor.add({
          name: "zetsu-live-request",
          description:
            'Run one governed Zetsu live request: /zetsu-live-request {"engagement_id":"...","method":"GET","url":"https://...","purpose":"..."}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "live request",
              "liveRequest",
              () => parseJsonText(prompt?.text, "zetsu-live-request"),
            );
          },
        });
        editor.add({
          name: "zetsu-models",
          description:
            'Query the complete paginated model catalogue: /zetsu-models [search] or /zetsu-models {"cursor":"...","limit":25,"provider":"...","search":"...","detail_model":"provider/model"}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "models",
              "models",
              () => parseModelsCommandText(prompt?.text),
            );
          },
        });
        editor.add({
          name: "zetsu-assign-model",
          description:
            'Assign a validated available model to a Zetsu specialist: /zetsu-assign-model {"specialist_id":"CRITIC","model_id":"provider/model","rationale":"..."}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "assign model",
              "assignModel",
              () => parseJsonText(prompt?.text, "zetsu-assign-model"),
            );
          },
        });
        editor.add({
          name: "zetsu-report-show",
          description:
            'Read a draft report: /zetsu-report-show {"engagement_id":"...","report_id":"..."}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "report show",
              "reportShow",
              () => parseJsonText(prompt?.text, "zetsu-report-show"),
            );
          },
        });
        editor.add({
          name: "zetsu-report-export",
          description:
            'Export a qualified draft report: /zetsu-report-export {"engagement_id":"...","report_id":"...","format":"pdf","output":"/path/report.pdf"}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "report export",
              "reportExport",
              () => parseJsonText(prompt?.text, "zetsu-report-export"),
            );
          },
        });
        editor.add({
          name: "zetsu-evidence-view",
          description:
            'View redacted evidence: /zetsu-evidence-view {"engagement_id":"...","evidence_id":"...","purpose":"..."}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(
              sessionID,
              "evidence view",
              "evidenceView",
              () => parseJsonText(prompt?.text, "zetsu-evidence-view"),
            );
          },
        });

        editor.add({
          name: "zetsu-engagement",
          description:
            'Manage engagements: /zetsu-engagement {"action":"list|show|config|validate_scope|assets|create|activate|pause|await_researcher|resume|complete", ...}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "engagement", "engagementManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-engagement", "list"),
            );
          },
        });
        editor.add({
          name: "zetsu-policy",
          description:
            'Manage program policy/ROE: /zetsu-policy {"action":"ingest|list|analyze|show|review|reject|check", ...}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "policy", "policyManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-policy", "list"),
            );
          },
        });
        editor.add({
          name: "zetsu-session",
          description:
            'Manage OpenCode/researcher-owned test identities and session files: /zetsu-session {"action":"profile_inspect|header_inspect|import_cookies|list|register", ...}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "session", "sessionIdentityManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-session", "list"),
            );
          },
        });
        editor.add({
          name: "zetsu-campaign",
          description:
            'Operate the autonomous research campaign lifecycle: /zetsu-campaign {"action":"start|status|list|show|pause|resume|stop|run_round|recover|pending|history|decisions", ...}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "campaign", "campaignManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-campaign", "status"),
            );
          },
        });
        editor.add({
          name: "zetsu-recon",
          description:
            'Run governed recon/hunt and inspect discovered context: /zetsu-recon {"action":"live_recon|live_hunt|import_context|context_report|traffic_analyze|browser", ...}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "recon", "reconManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-recon", "context_report"),
            );
          },
        });
        editor.add({
          name: "zetsu-research",
          description:
            'Inspect Features, Leads, Hypotheses, Investigations, plans, attempts, lineage, relationships, agents/specialists, learning, recon state, search and re-entry',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "research", "researchState", () =>
              parseDomainCommandText(prompt?.text, "zetsu-research", "overview"),
            );
          },
        });
        editor.add({
          name: "zetsu-execution",
          description:
            'Inspect capabilities/verifiers/operations and run governed probes via the real Execution Authority',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "execution", "executionManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-execution", "capabilities"),
            );
          },
        });
        editor.add({
          name: "zetsu-approval",
          description:
            'Inspect approval history/detail and submit explicit researcher approval decisions',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "approval", "approvalManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-approval", "list"),
            );
          },
        });
        editor.add({
          name: "zetsu-findings",
          description:
            'Inspect findings, verifications, Critic reviews/objections, Review Panel, triage and Evidence relationships',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "findings", "findingManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-findings", "list"),
            );
          },
        });
        editor.add({
          name: "zetsu-report",
          description:
            'List/show/status/draft/revisions/export redacted draft reports (never auto-submitted)',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "report", "reportManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-report", "list"),
            );
          },
        });
        editor.add({
          name: "zetsu-dashboard",
          description:
            'Check/start/open/restart/stop/recover the loopback Zetsu Dashboard and return its signed launch URL: /zetsu-dashboard [status|health|start|open|restart|stop|recover]',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "dashboard", "dashboardManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-dashboard", "open"),
            );
          },
        });
        editor.add({
          name: "zetsu-diagnostics",
          description:
            'Run runtime diagnostics (doctor, adapters, recovery, environment, runtime health)',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "diagnostics", "diagnosticsManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-diagnostics", "doctor"),
            );
          },
        });
        editor.add({
          name: "zetsu-program",
          description:
            'Read a public program page and create a draft Engagement + draft policy from its stated scope: /zetsu-program {"action":"extract|discover","url":"https://..."}',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "program", "programManage", () =>
              parseJsonText(prompt?.text, "zetsu-program"),
            );
          },
        });
        editor.add({
          name: "zetsu-intelligence",
          description:
            'Governed public-web research, methodology/blind-spot agents, synthesis, research knowledge, playbooks, techniques, taxonomy and specialist coordination',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "intelligence", "intelligenceManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-intelligence", "public_research"),
            );
          },
        });
        editor.add({
          name: "zetsu-runtime",
          description:
            'Inspect runtime controls: events, coverage, handoffs, checkpoints, notifications, scheduler, tools, kill switch, effect history, Evidence export and diagnostics',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "runtime", "runtimeManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-runtime", "control_status"),
            );
          },
        });
        editor.add({
          name: "zetsu-researcher",
          description:
            'Researcher-authenticated interventions, durable researcher sessions and shared tool calls (explicit researcher instruction required)',
          execute: async ({ sessionID, prompt }) => {
            await runCommandHandler(sessionID, "researcher", "researcherManage", () =>
              parseDomainCommandText(prompt?.text, "zetsu-researcher", "intervention_list"),
            );
          },
        });
      });
      log("registered", "27 commands");
    }

    if (typeof ctx?.tool?.transform === "function") {
      await ctx.tool.transform((editor) => {
        editor.namespace({
          name: "zetsu",
          description: "Governed Zetsu security research runtime controls",
        });
        const addTool = (name, description, entries, handlerName) => {
          const properties = {};
          const required = [];
          for (const [key, definition] of Object.entries(entries || {})) {
            const { required: isRequired, ...schema } = definition;
            properties[key] = schema;
            if (isRequired === true) required.push(key);
          }
          editor.add({
            name,
            description,
            input: {
              type: "object",
              properties,
              required,
              additionalProperties: false,
            },
            options: { namespace: "zetsu", codemode: true },
            execute: async (input, context) => {
              const sessionID = context?.sessionID;
              const outcome = await runHandler(handlerName, { ...(input || {}), sessionID });
              const content = outcome.ok
                ? serializeResult(outcome.result)
                : serializeResult({ error: outcome.error, ...(outcome.payload || {}) });
              return {
                content,
                metadata: { ok: outcome.ok },
              };
            },
          });
        };
        const props = (entries) => entries;
        addTool(
          "status",
          "Check Zetsu runtime readiness, live transport gate, engagements and host session binding",
          props({}),
          "status",
        );
        addTool(
          "list_engagements",
          "List Zetsu engagements and their lifecycle states",
          props({}),
          "listEngagements",
        );
        addTool(
          "bind_session",
          "Bind the current OpenCode session to an engagement in Zetsu's binding table",
          props({
            engagement_id: { type: "string", required: true, description: "Engagement id to bind" },
          }),
          "bind",
        );
        addTool(
          "current_binding",
          "Show which engagement the current OpenCode session is bound to",
          props({}),
          "binding",
        );
        addTool(
          "engagement_summary",
          "Show findings, evidence, reports, pending approvals and bindings for the session-bound engagement",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
          }),
          "summary",
        );
        addTool(
          "list_approvals",
          "List pending operation-bound approvals for the session-bound engagement",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
          }),
          "approvals",
        );
        addTool(
          "decide_approval",
          "Approve or reject one pending operation-bound approval for the session-bound engagement",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
            approval_id: { type: "string", required: true, description: "Pending approval id" },
            decision: { type: "string", required: true, enum: ["approve", "reject"], description: "Decision" },
          }),
          "decideApproval",
        );
        addTool(
          "live_request",
          "Send one request through Zetsu's policy/permit/approval/Evidence Execution Authority path; state-changing methods create a pending approval and require a later approved call with approval_id",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
            method: { type: "string", description: "GET, HEAD, POST, PUT, PATCH or DELETE" },
            url: { type: "string", required: true, description: "In-scope destination URL" },
            purpose: { type: "string", required: true, description: "Purpose bound into the operation fingerprint" },
            body: { type: "string", description: "Optional UTF-8 request body" },
            rollback_plan: { type: "string", description: "Recovery plan required for state-changing methods" },
            approval_id: { type: "string", description: "Approved operation-bound approval id" },
            header_file: { type: "string", description: "Path to owner-only session/header file" },
            allow_host: { type: "array", items: { type: "string" }, description: "Narrow destination allowlist" },
            local_lab: { type: "boolean", description: "Explicit loopback/RFC1918 local integration opt-in" },
          }),
          "liveRequest",
        );
        addTool(
          "models",
          "Query the complete paginated Zetsu/OpenCode model catalogue contract (providers, models, capabilities, availability reasons, assignments, effective models) without exposing credential values; use cursor for next pages or detail_model for exact provider/model detail",
          props({
            cursor: { type: "string", description: "Opaque next_cursor from a previous models page" },
            limit: { type: "integer", minimum: 1, maximum: 100, description: "Page size 1-100 (default 25)" },
            provider: { type: "string", description: "Exact provider_id filter" },
            search: { type: "string", description: "Case-insensitive provider/model/display name search" },
            detail_model: { type: "string", description: "Exact provider/model key for detailed lookup" },
          }),
          "models",
        );
        addTool(
          "assign_model",
          "Assign a catalogue-validated available model to a Zetsu specialist",
          props({
            specialist_id: { type: "string", required: true, description: "Specialist id such as CRITIC" },
            model_id: { type: "string", required: true, description: "Provider-qualified model key" },
            rationale: { type: "string", required: true, description: "Why this assignment is made" },
          }),
          "assignModel",
        );
        addTool(
          "clear_model",
          "Clear a specialist model override so the OpenCode-configured default applies again",
          props({
            specialist_id: { type: "string", required: true, description: "Specialist id" },
            rationale: { type: "string", required: true, description: "Why the override is cleared" },
          }),
          "clearModel",
        );
        addTool(
          "report_show",
          "Read one draft report belonging to the session-bound engagement",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
            report_id: { type: "string", required: true, description: "Report id" },
          }),
          "reportShow",
        );
        addTool(
          "report_export",
          "Export one report belonging to the session-bound engagement as markdown/json/html/pdf/sarif/csv/junit",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
            report_id: { type: "string", required: true, description: "Report id" },
            format: { type: "string", description: "Export format", enum: ["markdown", "json", "html", "pdf", "sarif", "csv", "junit"] },
            output: { type: "string", required: true, description: "Destination file path" },
          }),
          "reportExport",
        );
        addTool(
          "evidence_view",
          "View redacted evidence belonging to the session-bound engagement",
          props({
            engagement_id: { type: "string", required: true, description: "Bound engagement id" },
            evidence_id: { type: "string", required: true, description: "Evidence id" },
            purpose: { type: "string", description: "Access purpose recorded in the audit trail" },
            max_bytes: { type: "integer", description: "Bounded read size" },
          }),
          "evidenceView",
        );

        addTool(
          "engagement_manage",
          "Create/list/show/configure/validate/activate or manage the lifecycle of an Engagement through the real Zetsu runtime; activation requires exact confirmation.",
          props({
            action: { type: "string", required: true, enum: ["config", "validate_scope", "assets", "list", "show", "create", "activate", "pause", "await_researcher", "resume", "complete"], description: "Engagement operation" },
            engagement_id: { type: "string", description: "Engagement id" },
            name: { type: "string", description: "Program/engagement name for create" },
            scope_origin: { type: "string", description: "Exact authorized scope origin for create" },
            path_prefix: { type: "string", description: "Optional path prefix (default /)" },
            source_reference: { type: "string", description: "Written authorization/program policy reference for create" },
            confirmation: { type: "string", description: "Exact 'ACTIVATE <engagement_id>' confirmation for activation" },
            reason: { type: "string", description: "Reason for lifecycle transition" },
          }),
          "engagementManage",
        );
        addTool(
          "policy_manage",
          "Import, analyze, inspect, review, reject or check a program policy/ROE through ProgramPolicyIngestor; review/activation remain researcher-controlled.",
          props({
            action: { type: "string", required: true, enum: ["ingest", "list", "analyze", "show", "review", "reject", "check"], description: "Policy operation" },
            engagement_id: { type: "string", description: "Engagement id" },
            policy_id: { type: "string", description: "Program policy id" },
            program_name: { type: "string", description: "Program name for ingest" },
            source_reference: { type: "string", description: "Source URL/reference for ingest" },
            text: { type: "string", description: "Policy document text for ingest" },
            file: { type: "string", description: "Path to policy document for ingest" },
            reviewer: { type: "string", description: "Researcher identity recording review/rejection" },
            role: { type: "string", description: "Reviewer role RESEARCHER or APPROVER" },
            rationale: { type: "string", description: "Review/rejection rationale" },
            resolve: { type: "object", additionalProperties: { type: "string" }, description: "Object mapping ambiguity text (or __contradictions__) to decision" },
            host: { type: "string", description: "Host for policy check" },
            method: { type: "string", description: "HTTP method for policy check" },
            path: { type: "string", description: "Path for policy check" },
          }),
          "policyManage",
        );
        addTool(
          "session_identity_manage",
          "Validate owner-only session profile/header files, import cookie exports into host-scoped header files, list/register researcher-owned session identity metadata; raw values are never returned.",
          props({
            action: { type: "string", required: true, enum: ["profile_inspect", "header_inspect", "import_cookies", "list", "register"], description: "Session identity operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding for engagement actions" },
            profile_file: { type: "string", description: "Path to session profile JSON" },
            header_file: { type: "string", description: "Path to owner-only header file" },
            origin: { type: "string", description: "In-scope origin for cookie import" },
            export_path: { type: "string", description: "Path to Playwright/Chrome/Netscape cookie export" },
            output_path: { type: "string", description: "New owner-only header file path to create" },
            label: { type: "string", description: "Researcher-facing identity label" },
            role: { type: "string", description: "Identity role metadata" },
            tenant: { type: "string", description: "Researcher-declared tenant label" },
            auth_state: { type: "string", description: "Initial auth state metadata" },
          }),
          "sessionIdentityManage",
        );
        addTool(
          "campaign_manage",
          "Operate the governed autonomous campaign lifecycle: start (background scheduler), status/list/show, bounded run_round, pause/resume/stop, recover, pending work, decisions and history.",
          props({
            action: { type: "string", required: true, enum: ["list", "show", "status", "start", "run_round", "pause", "resume", "stop", "recover", "pending", "history", "decisions"], description: "Campaign operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding" },
            campaign_id: { type: "string", description: "Campaign id for show/decisions" },
            max_rounds: { type: "integer", minimum: 1, maximum: 10, description: "Background campaign max rounds" },
            max_actions: { type: "integer", minimum: 1, maximum: 50, description: "Per-round action budget" },
            total_action_budget: { type: "integer", minimum: 1, maximum: 500, description: "Total campaign action budget" },
            round: { type: "integer", minimum: 1, description: "Round number for run_round" },
            dedup_key: { type: "string", description: "Optional scheduler dedup key for idempotent start" },
          }),
          "campaignManage",
        );
        addTool(
          "recon_manage",
          "Run governed live recon/hunt, import offline context artifacts/Evidence/streams, inspect API context report, analyze traffic, or perform a bound browser capture.",
          props({
            action: { type: "string", required: true, enum: ["live_recon", "live_hunt", "import_context", "context_report", "import_evidence", "import_stream", "traffic_analyze", "browser"], description: "Recon operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding" },
            depth: { type: "string", enum: ["QUICK", "STANDARD", "DEEP"], description: "Recon/hunt depth" },
            allow_host: { type: "array", items: { type: "string" }, description: "Optional narrowed destination allowlist" },
            local_lab: { type: "boolean", description: "Explicit loopback/RFC1918 lab integration opt-in" },
            browser: { type: "boolean", description: "Explicit browser observation opt-in" },
            browser_url: { type: "array", items: { type: "string" }, description: "Absolute page URLs for browser observation" },
            wordlist_file: { type: "string", description: "Bounded local read-only path wordlist file" },
            oast_base_url: { type: "string", description: "Explicit controlled OAST receiver base URL" },
            oast_timeout: { type: "number", description: "OAST callback timeout seconds" },
            session_file: { type: "string", description: "Owner-only header file for identity A" },
            session_host: { type: "array", items: { type: "string" }, description: "Hosts identity A headers may be sent to" },
            session_label: { type: "string", description: "Label for identity A" },
            session_file_b: { type: "string", description: "Owner-only header file for identity B" },
            session_host_b: { type: "array", items: { type: "string" }, description: "Hosts identity B headers may be sent to" },
            session_label_b: { type: "string", description: "Label for identity B" },
            session_tenant: { type: "string", description: "Tenant label for identity A" },
            session_tenant_b: { type: "string", description: "Tenant label for identity B" },
            session_profile: { type: "string", description: "Session profile JSON path (up to two identities)" },
            feature_id: { type: "string", description: "Sweep only this feature" },
            phases: { type: "string", description: "Comma-separated methodology phases 1-22" },
            max_per_feature: { type: "integer", minimum: 1, maximum: 500, description: "Maximum live classes attempted per feature" },
            max_hypotheses: { type: "integer", minimum: 1, maximum: 5000, description: "Maximum hypotheses in live sweep" },
            resume: { type: "boolean", description: "Explicit researcher approval to resume/sweep non-active engagement" },
            draft_reports: { type: "boolean", description: "Draft reports for verified live findings (draft-only)" },
            file: { type: "string", description: "Offline artifact path for import_context" },
            evidence_id: { type: "string", description: "Stored Evidence id for import_evidence (GraphQL introspection response)" },
            session_id: { type: "string", description: "Browser session id for import_stream" },
            endpoint_path: { type: "string", description: "Endpoint path for import_evidence/import_stream" },
            base_url: { type: "string", description: "Base URL for relative imported context entries" },
            label: { type: "string", description: "Import/browser label" },
            server: { type: "string", description: "Host-declared browser MCP server name" },
            url: { type: "string", description: "Page URL for browser capture" },
          }),
          "reconManage",
        );
        addTool(
          "research_state",
          "Inspect Features, Leads, Hypotheses, Investigations, plans, attempts, lineage, relationships, agents/RA17 specialists, learning, recon state, handoff, search, re-entry events, or trigger bounded research re-entry.",
          props({
            action: { type: "string", required: true, enum: ["overview", "agents", "features", "leads", "hypotheses", "investigations", "plans", "attempts", "lineage", "relationships", "learning", "recon", "search", "handoff", "reentry", "reentry_trigger"], description: "Research state view/action" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding" },
            limit: { type: "integer", minimum: 1, maximum: 1000, description: "Bounded item limit" },
            query: { type: "string", description: "Search query for search action" },
            entity_id: { type: "string", description: "Optional entity id filter for relationships" },
            reason: { type: "string", description: "Reason for reentry_trigger" },
            max_features: { type: "integer", minimum: 1, maximum: 25, description: "Bounded re-entry feature limit" },
          }),
          "researchState",
        );
        addTool(
          "execution_manage",
          "Inspect execution capabilities/verifiers/operations and invoke governed execution paths (scenario, DOM/flow/parser-pair probes, GraphQL introspection, traffic replay) through the Execution Authority.",
          props({
            action: { type: "string", required: true, enum: ["capabilities", "verifiers", "operations_list", "operation_show", "recovery", "scenario_prepare", "scenario_execute", "dom_probe", "flow_probe", "parser_pair_probe", "graphql_introspect", "traffic_replay"], description: "Execution operation" },
            engagement_id: { type: "string", description: "Bound engagement id" },
            operation_id: { type: "string", description: "Execution operation id" },
            hypothesis_id: { type: "string", description: "Hypothesis id for verification/probes" },
            subclass_ids: { type: "array", items: { type: "string" }, description: "Subclass ids for verifier discovery" },
            browser_configured: { type: "boolean", description: "Whether host browser capability is configured" },
            oast_configured: { type: "boolean", description: "Whether OAST receiver is configured" },
            steps_file: { type: "string", description: "Path to JSON scenario steps file for scenario prepare/execute" },
            approvals: { type: "object", additionalProperties: { type: "string" }, description: "Map of scenario step_id to exact approval_id" },
            concurrent: { type: "array", items: { type: "string" }, description: "Scenario step ids in bounded concurrent group" },
            subclass_id: { type: "string", description: "Optional scenario verifier subclass" },
            attempt_id: { type: "string", description: "Test attempt id for probes" },
            query_param: { type: "string", description: "Query parameter carrying inert marker" },
            wait_ms: { type: "integer", minimum: 0, maximum: 8000, description: "Bounded wait for async flow sinks" },
            server: { type: "string", description: "Host-declared browser MCP server name" },
            phase: { type: "string", enum: ["prepare", "execute"], description: "Parser-pair phase" },
            approval_id: { type: "string", description: "Exact approved operation-bound approval id" },
            url: { type: "string", description: "Absolute target URL" },
            purpose: { type: "string", description: "Why this exact operation is performed" },
            header_file: { type: "string", description: "Owner-only header file path" },
            rollback_plan: { type: "string", description: "Recovery plan for state-changing operations" },
            allow_host: { type: "array", items: { type: "string" }, description: "Narrow destination allowlist" },
            local_lab: { type: "boolean", description: "Explicit loopback lab opt-in" },
            prepare_only: { type: "boolean", description: "GraphQL introspection: plan only, send nothing" },
            event_id: { type: "string", description: "Captured traffic event id for replay" },
            method: { type: "string", description: "HTTP method override" },
            body: { type: "string", description: "Optional request body" },
            body_file: { type: "string", description: "Path to request body file" },
            label: { type: "string", description: "Researcher-facing label" },
          }),
          "executionManage",
        );
        addTool(
          "approval_manage",
          "List/history/detail operation-bound approvals and submit explicit researcher approve/reject decisions; decisions are never automatic.",
          props({
            action: { type: "string", required: true, enum: ["list", "history", "detail", "decide"], description: "Approval operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding" },
            approval_id: { type: "string", description: "Approval id for detail/decide" },
            decision: { type: "string", enum: ["approve", "reject"], description: "Explicit researcher decision" },
            state: { type: "string", description: "Optional state filter for history/list" },
          }),
          "approvalManage",
        );
        addTool(
          "finding_manage",
          "Inspect findings, verifications, Critic reviews/objections, Review Panel current pass, Evidence relationships and researcher triage; exercise deterministic Critic and Review Panel gates.",
          props({
            action: { type: "string", required: true, enum: ["list", "detail", "critic", "panel", "ask_impact", "triage_list", "triage_get", "triage_set"], description: "Finding operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding" },
            finding_id: { type: "string", description: "Finding id" },
            evidence_ids: { type: "array", items: { type: "string" }, description: "Optional Evidence ids for critic review" },
            record: { type: "boolean", description: "Record critic/panel result when true" },
            vector: { type: "string", description: "CVSS 3.1 base vector for triage_set" },
            assessor: { type: "string", description: "Triage assessor identity" },
            rationale: { type: "string", description: "Triage rationale" },
            question: { type: "string", description: "Impact clarification question for panel ask_impact" },
            requested_by: { type: "string", description: "Requester identity for panel ask_impact" },
            limit: { type: "integer", minimum: 1, maximum: 1000, description: "Bounded finding list limit" },
          }),
          "findingManage",
        );
        addTool(
          "report_manage",
          "List/show/status/revisions/draft/export redacted draft reports through the real ReportWriter and report export services; drafts remain draft-only until researcher review.",
          props({
            action: { type: "string", required: true, enum: ["list", "show", "profiles", "revisions", "status", "draft", "export"], description: "Report operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding" },
            report_id: { type: "string", description: "Report id" },
            finding_id: { type: "string", description: "Finding id for draft generation" },
            profile: { type: "string", description: "Report profile for draft generation" },
            live: { type: "boolean", description: "Use live-wording draft path (default true)" },
            target_label: { type: "string", description: "Safe target label for draft" },
            reference_research: { type: "boolean", description: "Run governed public advisory report-writing reference research (RWA03; untrusted presentation references, never finding Evidence)" },
            format: { type: "string", enum: ["markdown", "json", "html", "pdf", "sarif", "csv", "junit"], description: "Export format" },
            output: { type: "string", description: "Export destination path" },
          }),
          "reportManage",
        );
        addTool(
          "dashboard_manage",
          "Check/start/restart/stop/recover the loopback Zetsu Dashboard and retrieve its signed local URL; automatic host browser opening is not exposed, so the returned clickable URL is the handoff.",
          props({
            action: { type: "string", required: true, enum: ["status", "health", "start", "restart", "stop", "url", "open", "recover"], description: "Dashboard lifecycle operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding for start/open/url/restart/recover" },
            port: { type: "integer", minimum: 1, maximum: 65535, description: "Optional explicit loopback port for start" },
          }),
          "dashboardManage",
        );
        addTool(
          "diagnostics_manage",
          "Run local runtime diagnostics: platform doctor, adapter boundary health, recovery marking, host environment summary or authoritative runtime health.",
          props({
            action: { type: "string", required: true, enum: ["doctor", "adapters", "recovery", "environment", "runtime_health"], description: "Diagnostics operation" },
            engagement_id: { type: "string", description: "Optional engagement id for recovery/request context" },
          }),
          "diagnosticsManage",
        );
        addTool(
          "program_manage",
          "Read a public bug-bounty/program page through the real host browser MCP (static HTTP fallback with honest warning), extract its stated scope, or create a DRAFT Engagement and DRAFT policy from the page. Never activates or authorizes testing.",
          props({
            action: { type: "string", required: true, enum: ["extract", "discover"], description: "extract returns parsed scope without writes; discover creates draft Engagement + draft policy" },
            url: { type: "string", required: true, description: "Absolute public http(s) program page URL" },
            name: { type: "string", description: "Optional program name override" },
            use_browser: { type: "boolean", description: "Use host-declared rendered browser MCP server (default true); false forces static HTTP" },
            server: { type: "string", description: "Optional host-declared browser MCP server name" },
          }),
          "programManage",
        );
        addTool(
          "intelligence_manage",
          "Governed public-web research and specialist intelligence: DDR-03 sanitised Internet research, RA18 methodology research, RA19 blind-spot review, RA20 synthesis, research knowledge/governance, learning knowledge, Playbooks, techniques, taxonomy and specialist assignments/work products.",
          props({
            action: { type: "string", required: true, enum: [
              "public_research", "methodology_research", "methodology_hypotheses", "methodology_refine",
              "blindspot_review", "blindspot_hypotheses", "synthesis_run", "synthesis_list",
              "research_needs", "research_proposals", "research_sources", "research_register_source",
              "research_sanitise", "research_knowledge", "research_record_knowledge", "research_promote",
              "research_novelty", "knowledge_search", "knowledge_explain", "knowledge_recommend",
              "playbooks_list", "playbooks_sources", "playbooks_show", "playbooks_select",
              "playbooks_transition", "playbooks_overlay_list", "techniques_list", "techniques_coverage",
              "techniques_for_feature", "taxonomy_list", "taxonomy_resolve", "taxonomy_classify",
              "taxonomy_gaps", "taxonomy_propose", "taxonomy_proposals", "taxonomy_decide", "taxonomy_apply",
              "specialists_definitions", "specialists_list", "specialists_assign", "specialists_produce",
              "specialists_consume", "specialists_set_state", "specialists_apply_followups",
            ], description: "Intelligence operation" },
            engagement_id: { type: "string", description: "Bound engagement id; defaults to current binding for engagement actions" },
            query: { type: "string", description: "Sanitised public research or knowledge search query" },
            source_urls: { type: "array", items: { type: "string" }, description: "Optional explicit public HTTPS URLs to read" },
            max_sources: { type: "integer", minimum: 1, maximum: 5, description: "Maximum public sources to return" },
            purpose: { type: "string", description: "Purpose recorded for public research request" },
            investigation_id: { type: "string", description: "Investigation id for contextual methodology/hypothesis refinement" },
            hypothesis_id: { type: "string", description: "Hypothesis id for methodology/blind-spot refinement" },
            vulnerability_class: { type: "string", description: "Vulnerability class for methodology research" },
            research_question: { type: "string", description: "Generic research question (engagement identifiers are deny-terms)" },
            finding_ids: { type: "array", items: { type: "string" }, description: "Methodology finding ids when proposing hypotheses" },
            external: { type: "boolean", description: "Use real governed public-web provider (default true); false uses local synthetic fixture" },
            trust: { type: "string", description: "Research source trust filter/classification" },
            source_type: { type: "string", description: "Type label for research_register_source" },
            name: { type: "string", description: "Source name for research_register_source" },
            provenance: { type: "string", description: "Source provenance URL/reference" },
            freshness: { type: "string", description: "Source freshness/review date" },
            restrictions: { type: "string", description: "Source usage restrictions" },
            text: { type: "string", description: "Text for research_sanitise" },
            deny_terms: { type: "array", items: { type: "string" }, description: "Terms that must not leave the process" },
            stage: { type: "string", description: "Knowledge stage filter or starting stage" },
            title: { type: "string", description: "Knowledge/novelty title" },
            problem: { type: "string", description: "Knowledge problem statement" },
            root_cause: { type: "string", description: "Knowledge root cause" },
            mechanism: { type: "string", description: "Knowledge mechanism or novelty mechanism" },
            preconditions: { type: "array", items: { type: "string" }, description: "Knowledge preconditions" },
            evidence_expectations: { type: "array", items: { type: "string" }, description: "Expected evidence for knowledge" },
            limitations: { type: "array", items: { type: "string" }, description: "Knowledge limitations" },
            uncertainty: { type: "string", description: "Knowledge uncertainty" },
            technique_id: { type: "string", description: "Technique identifier" },
            source_id: { type: "string", description: "Governed research source id" },
            knowledge_id: { type: "string", description: "Research or learning knowledge id" },
            to: { type: "string", description: "Target lifecycle stage for research_promote" },
            approver: { type: "string", description: "Explicit approver identity for lifecycle decision" },
            role: { type: "string", description: "Explicit role RESEARCHER or APPROVER" },
            rationale: { type: "string", description: "Rationale for promotion/transition/decision" },
            layer: { type: "string", description: "Learning layer for knowledge_search" },
            limit: { type: "integer", minimum: 1, maximum: 100, description: "Bounded result limit" },
            playbook_id: { type: "string", description: "Playbook id" },
            version: { type: "integer", minimum: 1, description: "Playbook version" },
            class_ids: { type: "array", items: { type: "string" }, description: "Playbook classification ids" },
            surface_ids: { type: "array", items: { type: "string" }, description: "Playbook surface ids" },
            technologies: { type: "array", items: { type: "string" }, description: "Playbook technologies" },
            capabilities: { type: "array", items: { type: "string" }, description: "Playbook capabilities" },
            target_status: { type: "string", description: "Target Playbook status" },
            actor: { type: "string", description: "Actor identity for transitions" },
            class_id: { type: "string", description: "Technique class filter" },
            surface_id: { type: "string", description: "Technique/taxonomy surface filter" },
            approved_only: { type: "boolean", description: "Return only APPROVED techniques" },
            feature_id: { type: "string", description: "Feature id for specialist assignment or techniques" },
            function_classes: { type: "array", items: { type: "string" }, description: "Specialist function classes; derived from Feature Evidence when omitted" },
            objective: { type: "string", description: "Specialist assignment objective" },
            assignment_id: { type: "string", description: "Specialist assignment id" },
            state: { type: "string", description: "Specialist assignment target state ACTIVE/PAUSED/RETIRED" },
            product_ids: { type: "array", items: { type: "string" }, description: "Specialist work product ids to consume" },
            dimension: { type: "string", description: "Taxonomy dimension filter" },
            entry_id: { type: "string", description: "Taxonomy entry id" },
            entity_type: { type: "string", description: "Taxonomy entity type" },
            entity_id: { type: "string", description: "Taxonomy entity id" },
            entry_ids: { type: "array", items: { type: "string" }, description: "Taxonomy entry ids" },
            status: { type: "string", description: "Status filter/target" },
            proposal_id: { type: "string", description: "Taxonomy proposal id" },
            approved: { type: "boolean", description: "Approve taxonomy proposal (APPROVER only)" },
            rejected: { type: "boolean", description: "Reject taxonomy proposal (APPROVER only)" },
          }),
          "intelligenceManage",
        );
        addTool(
          "runtime_manage",
          "Inspect and operate runtime observability/controls through real services: events, coverage, handoffs, signed checkpoints, notifications, scheduler status/cancel, tool/MCP boundary, kill switch (exact confirmation), effect classification/history, redacted Evidence export, capability matrix, Dashboard summary/export, search/relationships, and synthetic fixture diagnostics.",
          props({
            action: { type: "string", required: true, enum: [
              "events", "coverage", "coverage_registry_list", "coverage_registry_show",
              "coverage_registry_links", "coverage_registry_update", "handoff_list", "handoff_researcher",
              "checkpoints_create", "checkpoints_list", "checkpoints_inspect", "notifications_list",
              "notifications_ack", "scheduler_status", "scheduler_cancel", "control_status",
              "kill_switch_enable", "kill_switch_disable", "tools_list", "tools_boundary",
              "auth_accounts", "auth_sessions", "auth_attempts", "api_rest_matrix", "api_graphql_schema",
              "sensitive_analyze", "sensitive_list", "stateful_resources", "stateful_events",
              "stateful_files", "stateful_jobs", "effect_classify", "effect_history",
              "evidence_export", "capability_matrix", "vulnerability_coverage", "dashboard_summary", "dashboard_export",
              "search", "relationships", "mailbox_list", "mailbox_aliases", "mailbox_accounts",
              "oast_issue", "oast_callbacks", "oast_tokens",
            ], description: "Runtime observability/control operation" },
            engagement_id: { type: "string", description: "Bound engagement id (defaults to current binding for engagement-scoped actions)" },
            confirmation: { type: "string", description: "Exact confirmation for kill switch: ENABLE KILL SWITCH or DISABLE KILL SWITCH" },
            reason: { type: "string", description: "Reason for kill-switch or scheduler cancellation" },
            job_id: { type: "string", description: "Scheduler job id to cancel" },
            by: { type: "string", description: "Actor identity for notification acknowledgement/scheduler cancel" },
            checkpoint_id: { type: "string", description: "Checkpoint id to inspect" },
            notification_id: { type: "string", description: "Notification id to acknowledge" },
            unacknowledged_only: { type: "boolean", description: "List unacknowledged notifications only" },
            output: { type: "string", description: "Output path for redacted Evidence or Dashboard export" },
            principal: { type: "string", description: "Principal identity recorded for Evidence export" },
            family: { type: "string", description: "Capability family filter" },
            query: { type: "string", description: "Search query" },
            entity_id: { type: "string", description: "Entity id filter for relationships" },
            kind: { type: "string", description: "Search result kind filter" },
            limit: { type: "integer", minimum: 1, maximum: 1000, description: "Bounded result limit" },
            subclass_id: { type: "string", description: "Coverage subclass id" },
            capability: { type: "string", description: "Coverage capability" },
            status: { type: "string", description: "Coverage status" },
            provenance: { type: "string", description: "Coverage update provenance" },
            rationale: { type: "string", description: "Coverage update rationale" },
            actor: { type: "string", description: "Coverage update actor" },
            method: { type: "string", description: "HTTP method for effect classification" },
            resource: { type: "string", description: "Resource for effect classification" },
            intent: { type: "string", description: "Declared intent for effect classification" },
            rollback_plan: { type: "string", description: "Rollback plan for effect classification" },
            label: { type: "string", description: "Label for OAST token issue" },
            token_id: { type: "string", description: "Optional OAST token id filter" },
            ttl_seconds: { type: "integer", minimum: 1, maximum: 86400, description: "OAST token TTL seconds" },
            base_url: { type: "string", description: "Optional callback base URL for OAST token issue" },
          }),
          "runtimeManage",
        );
        addTool(
          "researcher_manage",
          "Researcher-authenticated interventions, durable researcher sessions and shared local tool calls through the real services. Only call interventions/feedback after explicit researcher instruction; the plugin issues a short-lived in-process OPENCODE-session identity and never returns credentials.",
          props({
            action: { type: "string", required: true, enum: [
              "intervention_list", "intervention_revise", "intervention_reject", "intervention_reopen",
              "intervention_split", "intervention_merge", "intervention_resolve_objection",
              "knowledge_feedback", "session_start", "session_execute", "session_resume", "session_close",
              "tool_call",
            ], description: "Researcher-authenticated operation" },
            engagement_id: { type: "string", description: "Bound engagement id (defaults to current binding)" },
            action_id: { type: "string", description: "Adaptive action id for revise/reject" },
            claim: { type: "string", description: "Revised hypothesis claim" },
            confidence: { type: "string", description: "Hypothesis confidence" },
            rationale: { type: "string", description: "Intervention rationale" },
            reason: { type: "string", description: "Rejection/feedback reason" },
            hypothesis_id: { type: "string", description: "Hypothesis id" },
            evidence_ids: { type: "array", items: { type: "string" }, description: "Evidence ids supporting intervention" },
            hypothesis_ids: { type: "array", items: { type: "string" }, description: "Hypothesis ids for merge" },
            children: { type: "array", items: { type: "object", additionalProperties: true }, description: "Split children [{title,claim}]" },
            title: { type: "string", description: "Merged hypothesis title" },
            claim_scope: { type: "object", additionalProperties: true, description: "Structured claim scope for context resolution" },
            objection_id: { type: "string", description: "Critic objection id to resolve" },
            resolution: { type: "string", description: "Objection resolution" },
            knowledge_id: { type: "string", description: "Knowledge id for feedback" },
            decision: { type: "string", description: "Feedback decision ACCEPTED/REJECTED" },
            investigation_id: { type: "string", description: "Optional investigation context for feedback" },
            command: { type: "string", description: "Durable researcher session command" },
            dedup_key: { type: "string", description: "Optional command dedup key" },
            researcher_session_id: { type: "string", description: "Durable researcher session id" },
            tool_name: { type: "string", description: "Shared tool catalog tool name" },
            arguments: { type: "object", additionalProperties: { type: "string" }, description: "Shared tool call arguments" },
          }),
          "researcherManage",
        );
      });
      log("registered tools");
    }

    if (typeof ctx?.event?.subscribe === "function") {
      // The plugin needs no event-driven child processes: every action is an
      // explicit command/tool call against durable Zetsu state, so restarts do
      // not lose campaigns or spawn duplicate runtimes.
    }

    return () => {
      disposed = true;
      log("plugin disposed", JSON.stringify({ disposed }));
    };
  },
};
