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
      });
      log("registered", "11 commands");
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
