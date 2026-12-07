"""Draft playbooks with authored summaries and public reference pointers.

Each citation supplies a source id, reference identifier, URL, and an authored
summary, not a verified or verbatim excerpt of the referenced material. Each
source and its relevance must be independently verified.

``import_sourced_playbooks`` stores the local summary and binds the playbook to
its SHA-256. This hash identifies the locally stored summary; it does not bind
or verify the original page or prove that the page was retrieved.

These are created as DRAFT and are not automatically approved. A human
APPROVER must promote them; nothing here makes a playbook executable, and no
playbook can prove a vulnerability.

Sources:
- OWASP Web Security Testing Guide (OWASP WSTG), CC BY-SA 4.0
- PortSwigger Web Security Academy (public topic pages)
- MITRE CWE (public weakness definitions)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Source registry ids must already exist in playbooks.SOURCES (seeded).
WSTG = "SRC-OWASP-WSTG"
PORTSWIGGER = "SRC-PORTSWIGGER-ACADEMY"
CWE = "SRC-MITRE-CWE"


@dataclass(frozen=True)
class SourceCitation:
    source_id: str
    reference: str
    url: str
    # Authored summary stored as snapshot content; its hash binds the local
    # summary, not the original page. Independently verify each source.
    excerpt: str


@dataclass(frozen=True)
class SourcedPlaybook:
    playbook_id: str
    title: str
    description: str
    class_ids: tuple[str, ...]
    surface_ids: tuple[str, ...]
    root_cause_ids: tuple[str, ...]
    impact_ids: tuple[str, ...]
    technologies: tuple[str, ...]
    feature_kinds: tuple[str, ...]
    preconditions: tuple[str, ...]
    objective: str
    questions: tuple[str, ...]
    hypothesis_patterns: tuple[str, ...]
    indicators: tuple[str, ...]
    methodology: tuple[str, ...]
    expected: tuple[str, ...]
    evidence: tuple[str, ...]
    positive: dict[str, str]
    negative: dict[str, str]
    invalid: tuple[str, ...]
    false_positive: tuple[str, ...]
    capabilities: tuple[str, ...]
    citations: tuple[SourceCitation, ...]
    risk: str = "LOW"


def sourced_playbooks() -> list[SourcedPlaybook]:
    """The curated, sourced playbook set.

    Ordered by family. Methodology steps are specific to the class; they are not
    a shared template with the class name substituted.
    """
    return [
        # ---------------- Authorization / access control ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHZ-04-IDOR",
            title="Direct object reference authorization (IDOR/BOLA)",
            description=(
                "Map parameters that reference objects directly, then attempt to "
                "reach another owner's object with an authorized second identity."
            ),
            class_ids=("AZ-01", "AZ-06"),
            surface_ids=("SURF-API-REST", "SURF-WEB-UI"),
            root_cause_ids=("RC-AUTHZ-OBJECT",),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-DATA-MODIFICATION"),
            technologies=("rest", "json", "html"),
            feature_kinds=("account", "object", "invoice", "file"),
            preconditions=(
                "two authorized accounts each owning a distinct object",
                "the object identifier is reachable in a request",
            ),
            objective=(
                "Determine whether an object reference is authorized against the "
                "authenticated owner rather than trusted from the request."
            ),
            questions=(
                "Which request values reference objects directly?",
                "Does substituting another owner's identifier return that object?",
            ),
            hypothesis_patterns=(
                "{method} {endpoint} must authorize {object_param} against the "
                "authenticated owner.",
            ),
            indicators=(
                "numeric or UUID identifier in path/query/body",
                "owner field in the response",
            ),
            methodology=(
                "Enumerate every location where user input references an object "
                "(database row, file, page, menu item).",
                "Obtain, from a second authorized test account, the identifier of "
                "an object that account owns and the first account should not see.",
                "Replay the request as the first account with the second account's "
                "identifier, keeping everything else constant.",
                "Compare status, body, and ownership between the baseline and the "
                "substituted request.",
                "Repeat for write operations where the endpoint supports them, "
                "since read and write authorization can differ.",
            ),
            expected=(
                "Baseline returns the caller's own object",
                "Substitution is denied or returns the caller's object only",
            ),
            evidence=(
                "baseline exchange with owner identity",
                "substituted exchange with alternate identifier",
                "object ownership binding",
            ),
            positive={"alternate": "another owner's object returned or modified"},
            negative={"alternate": "denied, or owner remains the caller"},
            invalid=(
                "both requests used the same account",
                "the object is genuinely shared/public",
            ),
            false_positive=(
                "confirm the object is not intentionally shared or public",
                "rule out caching returning the baseline response",
            ),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHZ-04",
                    "https://wstg.owasp.org/latest/09-Authorization/04-Insecure_Direct_Object_References",
                    "Map locations where user input references objects directly; "
                    "with at least two users covering different owned objects, "
                    "modify the parameter value and assess whether objects "
                    "belonging to other users can be retrieved.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-639",
                    "https://cwe.mitre.org/data/definitions/639.html",
                    "Authorization bypass through user-controlled key.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS",
            title="Authorization schema bypass",
            description=(
                "Test whether function-level and role checks can be bypassed by "
                "reaching the functionality through a different route or verb."
            ),
            class_ids=("AZ-02", "AZ-03"),
            surface_ids=("SURF-ADMIN-DEBUG", "SURF-API-REST"),
            root_cause_ids=("RC-AUTHZ-FUNCTION", "RC-TRUST-BOUNDARY"),
            impact_ids=(
                "IMPACT-PRIVILEGE-ESCALATION",
                "IMPACT-BOUNDARY-BYPASS",
            ),
            technologies=("rest", "html"),
            feature_kinds=("admin", "account", "role"),
            preconditions=(
                "a lower-privileged and a higher-privileged account",
                "a known privileged function or page",
            ),
            objective=(
                "Determine whether privileged functionality is enforced by "
                "authorization rather than by hiding UI or path."
            ),
            questions=(
                "Is the privileged function reachable directly by a low-privilege identity?",
                "Does an alternate verb or route reach the same handler?",
            ),
            hypothesis_patterns=(
                "{endpoint} must enforce authorization for {function} independent "
                "of how it is reached.",
            ),
            indicators=(
                "admin routes or menu items",
                "role checks in the UI only",
            ),
            methodology=(
                "Map functions available to each role and record which are denied.",
                "Request a privileged function directly as the low-privilege "
                "account, bypassing the UI path.",
                "Try alternate verbs, path casing, trailing slashes, and version "
                "prefixes that may route to the same handler.",
                "Compare the response body against the baseline denial, not just "
                "the status code.",
            ),
            expected=(
                "Low-privilege identity is denied on every route to the function",
                "A route returns privileged content or performs the action",
            ),
            evidence=(
                "role baseline for each function",
                "low-privilege direct request",
                "body comparison showing privileged content or action",
            ),
            positive={"bypass": "privileged function reachable by low privilege"},
            negative={"bypass": "denied on all attempted routes"},
            invalid=("no privileged function exists", "both accounts share the role"),
            false_positive=(
                "identical body with different status is not a bypass",
                "confirm the function actually executed, not just returned 200",
            ),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHZ-02",
                    "https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema",
                    "Verify how authorization is enforced and whether resources "
                    "or functionality can be reached by an identity that should "
                    "not have access, including by requesting the resource "
                    "directly rather than through the intended UI.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-863",
                    "https://cwe.mitre.org/data/definitions/863.html",
                    "Incorrect authorization.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHZ-03-PRIV-ESC",
            title="Horizontal and vertical privilege escalation",
            description=(
                "Check whether changing a role, tenant, or account context grants "
                "privileges the identity was never assigned."
            ),
            class_ids=("AZ-03", "AZ-04"),
            surface_ids=("SURF-API-REST", "SURF-ADMIN-DEBUG"),
            root_cause_ids=("RC-AUTHZ-FUNCTION", "RC-TENANT-SCOPE"),
            impact_ids=(
                "IMPACT-PRIVILEGE-ESCALATION",
                "IMPACT-ACCOUNT-TAKEOVER",
            ),
            technologies=("rest", "json"),
            feature_kinds=("role", "tenant", "account"),
            preconditions=("a user-level and an admin-level account",),
            objective=(
                "Determine whether role or tenant boundaries are enforced "
                "server-side for each privileged action."
            ),
            questions=(
                "Can a user-level identity invoke an admin action?",
                "Can a tenant-A identity act on tenant-B state?",
            ),
            hypothesis_patterns=(
                "{endpoint} must enforce {boundary} for every privileged action.",
            ),
            indicators=("role field", "tenant identifier", "admin action route"),
            methodology=(
                "List privileged actions and the role each requires.",
                "Attempt each action as the lower-privileged account.",
                "Attempt cross-tenant variants of the same action.",
                "Confirm the effect on server state, not only the response.",
            ),
            expected=(
                "Privileged actions require the assigned role",
                "Cross-tenant actions are rejected",
            ),
            evidence=(
                "role/tenant context for each attempt",
                "state change or denial",
            ),
            positive={"escalation": "privileged or cross-tenant action succeeded"},
            negative={"escalation": "action denied for the lower privilege"},
            invalid=("no role difference", "no tenant boundary"),
            false_positive=(
                "rule out a shared administrative account",
                "confirm state actually changed",
            ),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHZ-03",
                    "https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation",
                    "Test whether an identity can access resources or functions "
                    "reserved for a different role (vertical) or act on another "
                    "identity's resources at the same level (horizontal).",
                ),
                SourceCitation(
                    CWE,
                    "CWE-269",
                    "https://cwe.mitre.org/data/definitions/269.html",
                    "Improper privilege management.",
                ),
            ),
        ),
        # ---------------- Injection ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-04-SQLI",
            title="SQL injection detection and confirmation",
            description=(
                "Determine whether untrusted input changes SQL query semantics, "
                "using error, boolean, and time-based evidence."
            ),
            class_ids=("INJ-04",),
            surface_ids=("SURF-API-REST", "SURF-WEB-UI"),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-CODE-EXECUTION"),
            technologies=("sql", "rest"),
            feature_kinds=("search", "filter", "login", "report"),
            preconditions=(
                "a parameter that reaches a database query",
                "a stable baseline response",
            ),
            objective=(
                "Determine whether user input alters SQL query semantics rather "
                "than being treated as data."
            ),
            questions=(
                "Does a quote or comment change the response or error?",
                "Does a boolean pair change the result consistently?",
            ),
            hypothesis_patterns=(
                "{endpoint} must treat {param} as data, not as SQL syntax.",
            ),
            indicators=("quote or numeric parameter", "database error strings"),
            methodology=(
                "Record the baseline response and status for a benign value.",
                "Send a single quote and look for an error, status change, or "
                "body difference; confirm the marker is unique.",
                "Send a boolean pair that should not change results if input is "
                "data, and compare bodies.",
                "If timing is used, run interleaved trials and require the "
                "suspect group mean to exceed the control by at least two sigma.",
                "Confirm the semantic change is reproducible and not a WAF or "
                "generic error page.",
            ),
            expected=(
                "Input is treated as data; no semantic change",
                "Semantic change with reproducible evidence if vulnerable",
            ),
            evidence=(
                "baseline exchange",
                "probe exchanges with unique markers",
                "statistical trial data if time-based",
            ),
            positive={"query": "semantics changed reproducibly"},
            negative={"query": "identical behaviour across probes"},
            invalid=(
                "marker not unique in baseline",
                "single-shot timing outlier",
            ),
            false_positive=(
                "generic error page is not SQL injection",
                "single timing outlier is jitter, not signal",
            ),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-05",
                    "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection",
                    "Determine whether input data reaches a database query such "
                    "that injected SQL syntax can alter the query, using "
                    "techniques to observe errors, boolean differences, and "
                    "timing.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-89",
                    "https://cwe.mitre.org/data/definitions/89.html",
                    "Improper neutralization of special elements used in an SQL command.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-01-REFLECTED-XSS",
            title="Reflected cross-site scripting by output context",
            description=(
                "Locate reflected input and determine whether context-appropriate "
                "encoding prevents script execution."
            ),
            # Only reflected XSS: this technique requires script execution, which
            # is not the INJ-09 HTML-injection observable (markup without script).
            class_ids=("INJ-01",),
            surface_ids=("SURF-WEB-UI",),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-CODE-EXECUTION", "IMPACT-DATA-DISCLOSURE"),
            technologies=("html", "javascript"),
            feature_kinds=("search", "error", "profile", "redirect"),
            preconditions=(
                "a parameter reflected into the response",
                "a browser context to confirm execution",
            ),
            objective=(
                "Determine whether reflected input reaches an executable context "
                "without adequate encoding."
            ),
            questions=(
                "Which response context does the input land in?",
                "Is the encoding correct for that context?",
            ),
            hypothesis_patterns=(
                "{endpoint} must encode {param} for its output context.",
            ),
            indicators=("reflected parameter", "HTML attribute or script context"),
            methodology=(
                "Send a unique alphanumeric marker and locate it in the response.",
                "Classify the context: HTML body, attribute, URL, or script.",
                "Check whether context-appropriate encoding is applied at that "
                "point, not merely somewhere in the pipeline.",
                "Confirm execution in a browser context where authorized.",
            ),
            expected=(
                "Marker is encoded or rejected for its context",
                "Marker is rendered unencoded in an executable context if vulnerable",
            ),
            evidence=(
                "baseline response",
                "marker response with context excerpt",
                "browser execution confirmation where available",
            ),
            positive={"context": "marker unencoded in executable context"},
            negative={"context": "marker encoded or neutralized"},
            invalid=("non-unique marker", "marker absent from baseline"),
            false_positive=(
                "string presence is not execution",
                "check the marker does not occur naturally in the page",
            ),
            capabilities=("read_only_execution", "browser_context"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-01",
                    "https://wstg.owasp.org/latest/11-Injection/01-Reflected_Cross_Site_Scripting",
                    "Check whether user-supplied input is reflected in the "
                    "response and whether it is appropriately encoded for the "
                    "context in which it appears, such that script would execute.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "xss",
                    "https://portswigger.net/web-security/cross-site-scripting",
                    "Cross-site scripting arises when untrusted data is included "
                    "in the response without correct validation or encoding.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-18-SSRF",
            title="Server-side request forgery",
            description=(
                "Find server-side fetches of supplied URLs and test whether the "
                "destination is constrained to the intended target."
            ),
            class_ids=("SRF-01",),
            surface_ids=("SURF-API-REST", "SURF-FILE-PROCESSING"),
            root_cause_ids=("RC-INPUT-HANDLING", "RC-TRUST-BOUNDARY"),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-CODE-EXECUTION"),
            technologies=("http", "url"),
            feature_kinds=("import", "webhook", "image", "fetch"),
            preconditions=(
                "a feature that fetches a user-supplied or partially supplied URL",
                "an out-of-band observation channel",
            ),
            objective=(
                "Determine whether the server can be made to request a "
                "destination it was not intended to reach."
            ),
            questions=(
                "Does the feature fetch a URL or hostname supplied by the user?",
                "Can an out-of-band callback confirm the fetch?",
            ),
            hypothesis_patterns=(
                "{endpoint} must restrict {url_param} to allowed destinations.",
            ),
            indicators=("URL parameter", "webhook", "image fetch", "Referer use"),
            methodology=(
                "Identify every parameter incorporated into a server-side request, "
                "including partial URLs and values inside data formats.",
                "Use a unique out-of-band host to confirm the server actually "
                "fetches the supplied destination; a DNS-only hit is not enough.",
                "Test representative bypasses such as alternate IP encodings and "
                "redirects only where the program permits, and record each attempt.",
                "Distinguish a fetch from a reflected string by confirming the "
                "callback, not by the response body.",
            ),
            expected=(
                "Destination is allowlisted to the intended host",
                "Callback confirms an unexpected destination if vulnerable",
            ),
            evidence=(
                "baseline request",
                "out-of-band callback record",
                "destination binding",
            ),
            positive={"fetch": "out-of-band callback from a non-allowed destination"},
            negative={"fetch": "no callback, destination enforced"},
            invalid=("no server-side fetch", "DNS-only evidence"),
            false_positive=(
                "DNS-only callback is not impact",
                "a reflected URL string is not a fetch",
            ),
            capabilities=("read_only_execution", "oob_listener"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-19",
                    "https://wstg.owasp.org/latest/11-Injection/18-Server-Side_Request_Forgery",
                    "Attempt to make the server load or save content from a "
                    "destination it should not reach, exploiting trust that "
                    "internal back-end systems grant to the application server.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "ssrf",
                    "https://portswigger.net/web-security/ssrf",
                    "SSRF allows an attacker to cause the server-side application "
                    "to make requests to an unintended location; confirm the "
                    "server-side request itself, not a client-side reflection.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-918",
                    "https://cwe.mitre.org/data/definitions/918.html",
                    "The server receives a URL and retrieves it without "
                    "sufficiently ensuring the request is sent to the expected "
                    "destination.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-17-SSTI",
            title="Server-side template injection",
            description=(
                "Determine whether user input is evaluated as template syntax "
                "rather than rendered as literal text."
            ),
            class_ids=("INJ-07",),
            surface_ids=("SURF-API-REST", "SURF-WEB-UI"),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-CODE-EXECUTION", "IMPACT-DATA-DISCLOSURE"),
            technologies=("template", "html"),
            feature_kinds=("email_template", "preview", "report", "profile"),
            preconditions=(
                "a field whose value is rendered through a template engine",
                "a baseline that shows literal rendering",
            ),
            objective=(
                "Determine whether user input reaches a template evaluation "
                "context instead of being treated as data."
            ),
            questions=(
                "Is a mathematical expression in template syntax evaluated?",
                "Which template engine does the error or result imply?",
            ),
            hypothesis_patterns=(
                "{endpoint} must render {param} literally, not evaluate it.",
            ),
            indicators=("template syntax in input", "preview or email template feature"),
            methodology=(
                "Send a benign template-style mathematical expression and check "
                "whether the result is computed rather than echoed.",
                "If evaluated, identify the engine from its syntax behaviour and "
                "error output.",
                "Confirm evaluation is server-side and reproducible.",
            ),
            expected=(
                "Literal output of the supplied text",
                "Computed result or engine error if vulnerable",
            ),
            evidence=(
                "baseline literal output",
                "expression evaluation result",
            ),
            positive={"template": "expression evaluated server-side"},
            negative={"template": "input rendered literally"},
            invalid=("client-side evaluation only",),
            false_positive=("rule out client-side template rendering",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-18",
                    "https://wstg.owasp.org/latest/11-Injection/17-Server-side_Template_Injection",
                    "Determine whether user input is processed by a server-side "
                    "template engine such that template syntax in the input is "
                    "evaluated instead of being output as text.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "server-side-template-injection",
                    "https://portswigger.net/web-security/server-side-template-injection",
                    "Server-side template injection occurs when user input is "
                    "unsafely concatenated into a template.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-22-DESERIALIZATION",
            title="Insecure deserialization",
            description=(
                "Determine whether serialized input is trusted across a boundary "
                "such that object state or behaviour is attacker-influenced."
            ),
            class_ids=("SRF-07",),
            surface_ids=("SURF-API-REST", "SURF-FILE-UPLOAD"),
            root_cause_ids=("RC-INPUT-HANDLING", "RC-TRUST-BOUNDARY"),
            impact_ids=("IMPACT-CODE-EXECUTION", "IMPACT-DATA-MODIFICATION"),
            technologies=("serialization", "rest"),
            feature_kinds=("session", "import", "export", "cache"),
            preconditions=(
                "a field or artifact carrying a serialized object",
                "a way to observe the deserialization result",
            ),
            objective=(
                "Determine whether an attacker can influence the object graph "
                "reconstructed from serialized input."
            ),
            questions=(
                "Does the input carry a serialized structure the server reconstructs?",
                "Can a modified structure change behaviour or state?",
            ),
            hypothesis_patterns=(
                "{endpoint} must not deserialize attacker-controlled object graphs.",
            ),
            indicators=("base64 blob", "serialized cookie", "import artifact"),
            methodology=(
                "Identify serialized data in cookies, tokens, imports, or cache "
                "values and determine the format.",
                "Modify a benign field and confirm the server reflects the change, "
                "proving it deserializes attacker input.",
                "Assess whether object type or state can be changed beyond the "
                "intended fields.",
                "Do not attempt gadget chains or code execution; stop at "
                "demonstrated boundary violation.",
            ),
            expected=(
                "Tampered serialized input is rejected or signature-checked",
                "Tampered input is accepted and changes reconstructed state",
            ),
            evidence=(
                "original serialized artifact",
                "tampered artifact and observed result",
            ),
            positive={"deserialization": "tampered object accepted"},
            negative={"deserialization": "tampered object rejected"},
            invalid=("input is not serialized", "no observable effect"),
            false_positive=("confirm the format before claiming a gadget",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-23",
                    "https://wstg.owasp.org/latest/11-Injection/22-Insecure_Deserialization",
                    "Determine whether serialized data from untrusted sources is "
                    "deserialized without adequate controls, allowing manipulation "
                    "of the resulting object.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-502",
                    "https://cwe.mitre.org/data/definitions/502.html",
                    "Deserialization of untrusted data.",
                ),
            ),
        ),
        # ---------------- Browser / client-side ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-CLNT-07-CORS",
            title="Cross-origin resource sharing misconfiguration",
            description=(
                "Determine whether an untrusted origin can make a credentialed "
                "cross-origin read of authenticated data."
            ),
            class_ids=("BRW-02",),
            surface_ids=("SURF-API-REST", "SURF-BROWSER-PROTOCOL"),
            root_cause_ids=("RC-TRUST-BOUNDARY",),
            impact_ids=("IMPACT-DATA-DISCLOSURE",),
            technologies=("browser", "http"),
            feature_kinds=("api", "data"),
            preconditions=(
                "an authenticated endpoint returning sensitive data",
                "control over the Origin header",
            ),
            objective=(
                "Determine whether an arbitrary origin is trusted for "
                "credentialed reads."
            ),
            questions=(
                "Is Origin reflected in Access-Control-Allow-Origin?",
                "Is Access-Control-Allow-Credentials true?",
            ),
            hypothesis_patterns=(
                "{endpoint} must not permit credentialed reads from arbitrary origins.",
            ),
            indicators=("CORS headers", "credentials mode", "sensitive response"),
            methodology=(
                "Record the baseline CORS headers for the sensitive endpoint.",
                "Send a request with a foreign Origin and check whether it is "
                "reflected.",
                "Check whether credentials are allowed alongside the reflection.",
                "Confirm an actual cross-origin read in a browser; headers alone "
                "do not prove exposure.",
            ),
            expected=(
                "Foreign origin rejected or not credentialed",
                "Reflected origin with credentials plus a readable response",
            ),
            evidence=(
                "baseline CORS headers",
                "foreign-origin headers",
                "browser read confirmation",
            ),
            positive={"cors": "foreign origin allowed with credentials"},
            negative={"cors": "allowlist enforced, no credentials"},
            invalid=("endpoint is unauthenticated", "headers only, no read"),
            false_positive=(
                "wildcard without credentials is weaker than reflection with them",
                "headers alone are not a credentialed read",
            ),
            capabilities=("read_only_execution", "browser_context"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CLNT-07",
                    "https://wstg.owasp.org/latest/15-Client-side/07-Cross_Origin_Resource_Sharing",
                    "Inspect the Origin header handling and CORS response headers "
                    "to determine which origins are allowed and whether "
                    "credentials can be used, especially where responses contain "
                    "sensitive data.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-942",
                    "https://cwe.mitre.org/data/definitions/942.html",
                    "Analogy only, not the operative CORS source: CWE-942 "
                    "describes a permissive CSP/Flash cross-domain policy with "
                    "untrusted domains.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-SESS-05-CSRF",
            title="Cross-site request forgery",
            description=(
                "Determine whether a state-changing request can be forged from a "
                "foreign origin because anti-CSRF protection is missing or bypassable."
            ),
            class_ids=("BRW-01",),
            surface_ids=("SURF-WEB-UI", "SURF-API-REST"),
            root_cause_ids=("RC-TOKEN-BINDING", "RC-STATE-VALIDATION"),
            impact_ids=("IMPACT-DATA-MODIFICATION", "IMPACT-PRIVILEGE-ESCALATION"),
            technologies=("browser", "html"),
            feature_kinds=("account", "settings", "transfer"),
            preconditions=(
                "a state-changing endpoint",
                "an authenticated session",
            ),
            objective=(
                "Determine whether a cross-site request can cause a state change "
                "without the user's intent."
            ),
            questions=(
                "Does the request require an unpredictable anti-CSRF token?",
                "Is the token validated server-side and bound to the session?",
            ),
            hypothesis_patterns=(
                "{endpoint} must require a session-bound anti-CSRF token.",
            ),
            indicators=("state-changing form", "token field", "SameSite cookies"),
            methodology=(
                "Identify a state-changing request and record its parameters.",
                "Remove the anti-CSRF token and resend; note whether the state "
                "change still occurs.",
                "Test token reuse, token from another session, and method changes "
                "on the same handler.",
                "Confirm the effect on server state, not the response code.",
            ),
            expected=(
                "Request without a valid token is rejected",
                "State changes without a valid token if vulnerable",
            ),
            evidence=(
                "baseline state-changing request",
                "token-removed request",
                "before/after state",
            ),
            positive={"csrf": "state changed without valid token"},
            negative={"csrf": "request rejected without valid token"},
            invalid=("endpoint is read-only", "no authenticated state"),
            false_positive=(
                "confirm the state actually changed",
                "rule out a token supplied elsewhere in the request",
            ),
            capabilities=("read_only_execution", "session_lifecycle_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-SESS-05",
                    "https://wstg.owasp.org/latest/10-Session_Management/05-Cross_Site_Request_Forgery",
                    "Determine whether an application can be induced to perform "
                    "an unintended state-changing action on behalf of an "
                    "authenticated user, and whether anti-CSRF tokens are "
                    "required and validated.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-352",
                    "https://cwe.mitre.org/data/definitions/352.html",
                    "Cross-site request forgery.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-SESS-10-JWT",
            title="JSON Web Token handling",
            description=(
                "Determine whether a JWT is validated for signature, algorithm, "
                "expiry, issuer, and audience before its claims are trusted."
            ),
            class_ids=("AUTH-06", "AUTH-01"),
            surface_ids=("SURF-AUTH-FLOW", "SURF-API-REST"),
            root_cause_ids=("RC-TOKEN-BINDING", "RC-TRUST-BOUNDARY"),
            impact_ids=(
                "IMPACT-ACCOUNT-TAKEOVER",
                "IMPACT-PRIVILEGE-ESCALATION",
            ),
            technologies=("jwt", "rest"),
            feature_kinds=("auth", "api", "session"),
            preconditions=(
                "an API that authenticates with a JWT",
                "an authorized account",
            ),
            objective=(
                "Determine whether token claims are trusted only after complete "
                "validation."
            ),
            questions=(
                "Is the signature verified with the expected algorithm?",
                "Are expiry, issuer, and audience enforced?",
            ),
            hypothesis_patterns=(
                "{endpoint} must validate JWT integrity and claims before trust.",
            ),
            indicators=("eyJ token", "Authorization: Bearer", "alg header"),
            methodology=(
                "Decode the token and record header, claims, and expiry.",
                "Test whether an altered claim (role, subject, tenant) still "
                "grants access with the original signature.",
                "Check algorithm handling and whether unsigned or mismatched "
                "algorithms are accepted.",
                "Test expired and wrong-audience tokens; confirm rejection.",
            ),
            expected=(
                "Altered or expired tokens are rejected",
                "An altered token is accepted if validation is incomplete",
            ),
            evidence=(
                "original token claims",
                "tampered token and response",
            ),
            positive={"jwt": "tampered claims accepted"},
            negative={"jwt": "tampered or expired token rejected"},
            invalid=("token is opaque, not JWT",),
            false_positive=("confirm the claim change actually affected access",),
            capabilities=("read_only_execution", "account_token_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-SESS-10",
                    "https://wstg.owasp.org/latest/10-Session_Management/10-JSON_Web_Tokens",
                    "Assess whether the application validates JWT signature, "
                    "algorithm, expiry, and claim contents before trusting the "
                    "token for authorization.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "jwt",
                    "https://portswigger.net/web-security/jwt",
                    "JWT security depends on correct signature verification and "
                    "algorithm handling; insecure handling permits forged tokens.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-347",
                    "https://cwe.mitre.org/data/definitions/347.html",
                    "Improper verification of cryptographic signature.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-16-HOST-HEADER",
            title="Host header injection",
            description=(
                "Determine whether an untrusted Host or forwarding header reaches "
                "a trusted URL, redirect, or cache."
            ),
            class_ids=("BRW-06",),
            surface_ids=("SURF-WEB-UI", "SURF-API-REST"),
            root_cause_ids=("RC-TRUST-BOUNDARY", "RC-CONFIGURATION"),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-ACCOUNT-TAKEOVER"),
            technologies=("http", "html"),
            feature_kinds=("password_reset", "redirect", "email"),
            preconditions=(
                "an endpoint that builds absolute URLs from the request",
                "an out-of-band or observable effect",
            ),
            objective=(
                "Determine whether the Host or a forwarding header is trusted for "
                "URL construction."
            ),
            questions=(
                "Does the response or an email contain the supplied host?",
                "Is the value validated against an allowlist?",
            ),
            hypothesis_patterns=(
                "{endpoint} must not build trusted URLs from {header}.",
            ),
            indicators=("absolute URL in response", "password reset link"),
            methodology=(
                "Send the baseline request and record any generated absolute URL.",
                "Send the same request with a foreign Host and with forwarding "
                "headers such as X-Forwarded-Host.",
                "Check the response and any generated email or link for the "
                "supplied value.",
                "Distinguish a reflected string from a used value by observing the "
                "effect.",
            ),
            expected=(
                "Generated URLs use the configured canonical host",
                "Supplied host appears in a trusted URL if vulnerable",
            ),
            evidence=(
                "baseline generated URL",
                "foreign-host response or email",
            ),
            positive={"host": "supplied host used in a trusted URL"},
            negative={"host": "configured host enforced"},
            invalid=("no absolute URL is generated",),
            false_positive=("a reflected header is not a used host",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-17",
                    "https://wstg.owasp.org/latest/11-Injection/16-Host_Header_Injection",
                    "Determine whether the application trusts the Host header or "
                    "forwarding headers for URL generation, redirects, or other "
                    "security-relevant decisions.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-346",
                    "https://cwe.mitre.org/data/definitions/346.html",
                    "Origin validation error: the product does not properly verify "
                    "that the source of data or communication is valid.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-CONFIG-14-CACHE-POISON",
            title="Web cache poisoning",
            description=(
                "Determine whether unkeyed request input is stored and served to "
                "another user. The methodology tests shared-cache poisoning only; "
                "it contains no cache-deception step (no authenticated-content "
                "path confusion), so it does not claim BRW-08."
            ),
            # BRW-07 is the poisoning mechanism these steps test; MIS-07 covers the
            # shared-cache keying/configuration defect the baseline establishes.
            # BRW-08 (cache deception) was removed: no step caches authenticated
            # content under a public path.
            class_ids=("BRW-07", "MIS-07"),
            surface_ids=("SURF-BROWSER-PROTOCOL", "SURF-WEB-UI"),
            root_cause_ids=("RC-TRUST-BOUNDARY", "RC-CONFIGURATION"),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-BOUNDARY-BYPASS"),
            technologies=("http", "cache"),
            feature_kinds=("page", "api", "download"),
            preconditions=(
                "a cache in front of the application",
                "an input the cache does not key on",
            ),
            objective=(
                "Determine whether attacker-controlled input reaches another "
                "user's cached response."
            ),
            questions=(
                "Which request inputs are not part of the cache key?",
                "Does a poisoned response get served to a fresh client?",
            ),
            hypothesis_patterns=(
                "{endpoint} must not serve content derived from unkeyed input to "
                "other users.",
            ),
            indicators=("cache headers", "unkeyed header", "extension trick"),
            methodology=(
                "Establish a cache baseline and confirm the response is cached "
                "and reused.",
                "Introduce a unique marker through one suspected unkeyed input at "
                "a time.",
                "Request the resource as a fresh client and check whether the "
                "marker is served.",
                "Clean up the poisoned entry where the program allows, and record "
                "the marker so the test is reversible.",
            ),
            expected=(
                "Responses are keyed on all relevant input",
                "Marker is served to another client if poisoned",
            ),
            evidence=(
                "cache baseline and marker request",
                "fresh-client response containing the marker",
            ),
            positive={"cache": "unkeyed marker served to another client"},
            negative={"cache": "marker not served; response keyed correctly"},
            invalid=("no shared cache", "marker not unique"),
            false_positive=(
                "a marker in your own response is not poisoning",
                "confirm a separate client received it",
            ),
            capabilities=("read_only_execution", "cache_probe"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CONFIG-14",
                    "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/14-Web_Cache_Poisoning",
                    "Assess whether the cache stores content influenced by input "
                    "that is not part of the cache key, so that a poisoned or "
                    "private response is later served to other users.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "web-cache-poisoning",
                    "https://portswigger.net/web-security/web-cache-poisoning",
                    "Web cache poisoning occurs when an attacker causes the cache "
                    "to serve a harmful response to other users.",
                ),
            ),
        ),
        # ---------------- Business logic ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSLOGIC-06-WORKFLOW",
            title="Workflow circumvention and state ordering",
            description=(
                "Determine whether required steps, ordering, or preconditions can "
                "be skipped while still achieving the protected outcome."
            ),
            class_ids=("BL-01", "BL-06"),
            surface_ids=("SURF-WORKFLOW", "SURF-API-WORKFLOW"),
            root_cause_ids=("RC-STATE-VALIDATION",),
            impact_ids=(
                "IMPACT-BUSINESS-VALUE-LOSS",
                "IMPACT-BOUNDARY-BYPASS",
            ),
            technologies=("rest", "workflow"),
            feature_kinds=("checkout", "onboarding", "approval", "refund"),
            preconditions=(
                "a multi-step workflow with an enforced order",
                "a way to reach a later step directly",
            ),
            objective=(
                "Determine whether the server enforces step ordering and "
                "preconditions or trusts the client to follow them."
            ),
            questions=(
                "Which steps are required before the protected outcome?",
                "Can a later step be requested directly?",
            ),
            hypothesis_patterns=(
                "{workflow} must enforce {step} before {outcome}.",
            ),
            indicators=("multi-step wizard", "state field", "step parameter"),
            methodology=(
                "Map the intended step order and the state each step sets.",
                "Attempt the protected outcome while skipping one required step.",
                "Attempt to replay or reorder steps that should be sequential.",
                "Confirm the business outcome, not the response code.",
            ),
            expected=(
                "The outcome requires all mandatory steps",
                "Skipping a step still produces the outcome if vulnerable",
            ),
            evidence=(
                "baseline ordered flow",
                "step-skipped flow and resulting state",
            ),
            positive={"workflow": "outcome achieved while skipping a required step"},
            negative={"workflow": "outcome refused without the required steps"},
            invalid=("workflow has no enforced order",),
            false_positive=("confirm the business effect, not just a 200",),
            capabilities=("read_only_execution", "workflow_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-06",
                    "https://wstg.owasp.org/latest/14-Business_Logic/06-Circumvention_of_Work_Flows",
                    "Assess whether the application enforces the intended sequence "
                    "and preconditions of a business workflow, or whether steps "
                    "can be skipped or reordered to reach a protected outcome.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-841",
                    "https://cwe.mitre.org/data/definitions/841.html",
                    "Improper enforcement of behavioral workflow.",
                ),
            ),
        ),
        # ---------------- Authentication ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHN-08-RESET",
            title="Password reset and recovery flow",
            description=(
                "Determine whether recovery tokens are unpredictable, bound, "
                "single-use, and expire, and whether the channel can be poisoned."
            ),
            class_ids=("AUTH-03", "AUTH-02"),
            surface_ids=("SURF-AUTH-FLOW",),
            root_cause_ids=("RC-TOKEN-BINDING", "RC-STATE-VALIDATION"),
            impact_ids=("IMPACT-ACCOUNT-TAKEOVER",),
            technologies=("http", "email"),
            feature_kinds=("auth", "recovery"),
            preconditions=(
                "a password reset flow using a researcher-controlled mailbox",
                "an authorized account",
            ),
            objective=(
                "Determine whether the reset token can be reused, predicted, "
                "leaked, or applied to another account."
            ),
            questions=(
                "Is the token single-use and time-bound?",
                "Is the token bound to the requesting account?",
            ),
            hypothesis_patterns=(
                "Password reset must bind {token} to the account and invalidate it "
                "after use.",
            ),
            indicators=("reset link", "token parameter", "host in link"),
            methodology=(
                "Request a reset for a controlled account and capture the token "
                "from the controlled mailbox.",
                "Use the token once, then reuse it and check whether it is "
                "rejected.",
                "Check expiry and whether the token is bound to the account.",
                "Inspect the link for host or redirect values that could be "
                "poisoned, without sending anything to third parties.",
            ),
            expected=(
                "Token is single-use, expiring, and account-bound",
                "Reuse or cross-account use succeeds if vulnerable",
            ),
            evidence=(
                "reset request and token provenance",
                "reuse or cross-account attempt result",
            ),
            positive={"reset": "token reusable, predictable, or cross-account"},
            negative={"reset": "token rejected on reuse or cross-account use"},
            invalid=("no controlled mailbox", "token not obtainable"),
            false_positive=("confirm the account state actually changed",),
            # Controlled mailbox: research_core.mailbox.SyntheticMailbox issues,
            # audits, expires, and single-consumes synthetic messages, including
            # kind="PASSWORD_RESET" (issue_verification / consume_verification).
            # Reset tokens themselves: research_core.auth_mock.SyntheticAuthDomain
            # request_password_reset / validate_reset_token / reset_password.
            # Both are local and synthetic; neither is a real mail account.
            capabilities=("read_only_execution", "controlled_mailbox"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHN-09",
                    "https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities",
                    "Assess the password change and reset process for weak token "
                    "generation, reuse, missing expiry, and insufficient binding "
                    "to the account, which can permit account takeover.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-640",
                    "https://cwe.mitre.org/data/definitions/640.html",
                    "Weak password recovery mechanism for forgotten password.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHN-10-MFA",
            title="Multi-factor authentication",
            description=(
                "Determine whether the second factor can be bypassed, replayed, "
                "brute-forced without limits, or skipped for sensitive actions."
            ),
            class_ids=("AUTH-04",),
            surface_ids=("SURF-AUTH-FLOW",),
            root_cause_ids=("RC-TOKEN-BINDING", "RC-STATE-VALIDATION"),
            impact_ids=("IMPACT-ACCOUNT-TAKEOVER",),
            technologies=("http", "otp"),
            feature_kinds=("auth", "mfa"),
            preconditions=(
                "an account with a second factor controlled by the researcher",
                "a supported enrollment flow",
            ),
            objective=(
                "Determine whether the second factor is genuinely required and "
                "resistant to replay and brute force."
            ),
            questions=(
                "Can the post-authentication state be reached without the factor?",
                "Is the code single-use and rate-limited?",
            ),
            hypothesis_patterns=(
                "MFA must be enforced before {action} and codes must be "
                "single-use.",
            ),
            indicators=("OTP field", "partial-auth state", "recovery options"),
            methodology=(
                "Authenticate and stop at the factor challenge; attempt to reach a "
                "protected page directly.",
                "Replay a consumed code and check rejection.",
                "Check whether sensitive actions require a fresh factor.",
                "Record rate limiting behaviour rather than attempting exhaustive "
                "brute force.",
            ),
            expected=(
                "Protected state requires a fresh valid factor",
                "Access reached without the factor if vulnerable",
            ),
            evidence=(
                "partial-auth state",
                "factor-skipped or replayed attempt result",
            ),
            positive={"mfa": "factor bypassed, replayed, or downgraded"},
            negative={"mfa": "factor enforced and single-use"},
            invalid=("no controlled factor",),
            false_positive=("confirm protected state was actually reached",),
            # Controlled factor: research_core.auth_mock.SyntheticAuthDomain.login
            # enforces the MFA challenge (MFA_REQUIRED / INVALID_MFA at lines
            # 424-495) against the researcher-known codes seeded in
            # SYNTHETIC_ACCOUNTS (mfa_enabled / mfa_code). It models the factor
            # challenge and session auth_level, not OTP replay or rate limiting.
            capabilities=("read_only_execution", "controlled_mfa"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHN-11",
                    "https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication",
                    "Assess whether multi-factor authentication is enforced for "
                    "sensitive operations and whether codes or backup mechanisms "
                    "can be bypassed or brute-forced.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-287",
                    "https://cwe.mitre.org/data/definitions/287.html",
                    "Improper authentication.",
                ),
            ),
        ),
        # ---------------- API / GraphQL ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-APIT-02-BOLA",
            title="API broken object-level authorization",
            description=(
                "Test API object access across identities at the object level, "
                "including batch and nested identifiers."
            ),
            # AZ-07 (cross-API inconsistency) was removed: this methodology probes
            # one interface, not equivalent resources across two interfaces.
            class_ids=("AZ-01", "AZ-06"),
            surface_ids=("SURF-API-REST", "SURF-API-GRAPHQL"),
            root_cause_ids=("RC-AUTHZ-OBJECT",),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-DATA-MODIFICATION"),
            technologies=("rest", "graphql", "json"),
            feature_kinds=("api", "object"),
            preconditions=(
                "two API identities owning distinct objects",
                "object identifiers returned by the API",
            ),
            objective=(
                "Determine whether API object access is authorized per object for "
                "every identity that can reach it."
            ),
            questions=(
                "Does every API route taking an object id enforce ownership?",
                "Do batch and nested lookups enforce the same check?",
            ),
            hypothesis_patterns=(
                "API {route} must authorize {object_id} against the caller.",
            ),
            indicators=("id in path", "batch ids", "nested object field"),
            methodology=(
                "Enumerate API routes that accept object identifiers.",
                "Collect object ids owned by a second identity.",
                "Request each object as the first identity, including batch and "
                "nested forms.",
                "Compare returned objects against ownership, not status code alone.",
            ),
            expected=(
                "Every object is authorized against the caller",
                "Another identity's object is returned if vulnerable",
            ),
            evidence=(
                "object id ownership map",
                "cross-identity responses",
            ),
            positive={"bola": "another identity's object returned"},
            negative={"bola": "denied or empty for non-owned objects"},
            invalid=("single identity", "objects are public"),
            false_positive=("confirm the object belongs to another identity",),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-APIT-02",
                    "https://wstg.owasp.org/latest/16-API_Testing/02-API_Broken_Object_Level_Authorization",
                    "Test whether API endpoints enforce object-level authorization, "
                    "by attempting to access objects belonging to other users "
                    "through direct object references in API requests.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-GRAPHQL",
            title="GraphQL authorization and data exposure",
            description=(
                "Check resolver-level authorization, field exposure, batching, and "
                "whether introspection or aliases widen access."
            ),
            class_ids=("AZ-02", "AZ-06", "MIS-01"),
            surface_ids=("SURF-API-GRAPHQL",),
            root_cause_ids=("RC-AUTHZ-OBJECT", "RC-AUTHZ-FUNCTION"),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-PRIVILEGE-ESCALATION"),
            technologies=("graphql",),
            feature_kinds=("api", "graphql"),
            preconditions=(
                "a GraphQL endpoint and two identities",
                "permission to query the schema",
            ),
            objective=(
                "Determine whether GraphQL resolvers and fields enforce "
                "authorization for every identity."
            ),
            questions=(
                "Do nested and field-level fields enforce the same authz as top-level?",
                "Can aliases or batching bypass a per-request check?",
            ),
            hypothesis_patterns=(
                "GraphQL {field} must authorize {node} against the caller.",
            ),
            indicators=("node() lookups", "nested fields", "aliases"),
            methodology=(
                "Map the query surface and identify node or id lookups.",
                "Query fields as a low-privileged identity, including nested "
                "objects and aliases.",
                "Compare whether field-level data is filtered per identity.",
                "Test batched operations for per-operation authorization.",
            ),
            expected=(
                "Every field and resolver enforces authorization",
                "Unauthorized fields or nodes are returned if vulnerable",
            ),
            evidence=(
                "query and identity context",
                "unauthorized field/node result",
            ),
            positive={"graphql": "unauthorized node or field returned"},
            negative={"graphql": "fields filtered or rejected per identity"},
            invalid=("no schema access", "single identity"),
            false_positive=("confirm the field belongs to another identity",),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-APIT-99",
                    "https://wstg.owasp.org/latest/16-API_Testing/99-GraphQL",
                    "Assess GraphQL endpoints for introspection exposure, "
                    "resolver-level and field-level authorization, and whether "
                    "queries can access data the caller should not see.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "graphql",
                    "https://portswigger.net/web-security/graphql",
                    "GraphQL testing focuses on introspection and on bypassing "
                    "rate limits through aliases.",
                ),
            ),
        ),
        # ---------------- OAuth ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHZ-05-OAUTH",
            title="OAuth 2.0 authorization flow weaknesses",
            description=(
                "Assess redirect_uri validation, state/nonce handling, PKCE, and "
                "grant types for authorization-code and token leakage."
            ),
            class_ids=("AUTH-06", "AUTH-02"),
            surface_ids=("SURF-AUTH-FLOW",),
            root_cause_ids=("RC-TOKEN-BINDING", "RC-TRUST-BOUNDARY"),
            impact_ids=(
                "IMPACT-ACCOUNT-TAKEOVER",
                "IMPACT-DATA-DISCLOSURE",
            ),
            technologies=("oauth2", "oidc", "http"),
            feature_kinds=("auth", "oauth"),
            preconditions=(
                "an OAuth client and provider in scope",
                "an authorized test account",
            ),
            objective=(
                "Determine whether the authorization flow protects the code and "
                "token against interception and misuse."
            ),
            questions=(
                "Is redirect_uri strictly validated?",
                "Are deprecated grant types or missing PKCE in use?",
            ),
            hypothesis_patterns=(
                "OAuth {flow} must bind {code} to the client and validate "
                "redirect_uri.",
            ),
            indicators=("redirect_uri", "state parameter", "grant_type"),
            methodology=(
                "Record the authorization request and identify the grant type and "
                "whether PKCE is present.",
                "Test redirect_uri validation with alternate paths and hosts, "
                "recording each attempt.",
                "Check state and nonce handling for CSRF and replay.",
                "Confirm whether an intercepted code can be redeemed from another "
                "context, without accessing third-party accounts.",
            ),
            expected=(
                "redirect_uri is strictly validated and codes are single-use",
                "Code or token leakage is possible if vulnerable",
            ),
            evidence=(
                "authorization request",
                "redirect_uri validation result",
                "code redemption context",
            ),
            positive={"oauth": "code or token reachable by another context"},
            negative={"oauth": "strict redirect validation and bound codes"},
            invalid=("no in-scope OAuth client",),
            false_positive=("an open redirect alone is not OAuth impact",),
            # Deliberately still a gap: there is no OAuth/OIDC authorization
            # server, client registry, redirect_uri validation, state/PKCE
            # handling, or code-redemption path anywhere in src/. The only
            # AUTH-06 artifact is the fixed marker fixture
            # research_core.class_mock.CLASS_FIXTURES["oauth_flaw"], which
            # reports a pre-configured observation and models no flow. Removing
            # this requirement would claim a capability the runtime lacks.
            capabilities=("read_only_execution", "oauth_client_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHZ-05",
                    "https://wstg.owasp.org/latest/09-Authorization/05-OAuth_Weaknesses",
                    "Review the OAuth grant types in use and test redirect_uri "
                    "handling, state and PKCE usage, and whether authorization "
                    "codes or tokens can be intercepted or reused improperly.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "oauth",
                    "https://portswigger.net/web-security/oauth",
                    "OAuth vulnerabilities commonly arise from weak redirect_uri "
                    "validation, missing state checks, and flawed code exchange.",
                ),
            ),
        ),
        # ---------------- Misconfiguration ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-CONFIG-03-BACKUP",
            title="Backup and unreferenced sensitive files",
            description=(
                "Check for old backups, configuration, and unreferenced files that "
                "expose application state or credentials."
            ),
            class_ids=("MIS-05", "MIS-01"),
            surface_ids=("SURF-WEB-UI",),
            root_cause_ids=("RC-CONFIGURATION",),
            impact_ids=("IMPACT-DATA-DISCLOSURE",),
            technologies=("http", "filesystem"),
            feature_kinds=("static", "deployment"),
            preconditions=(
                "an in-scope host that serves static files",
                "permission to request commonly-named paths",
            ),
            objective=(
                "Determine whether unreferenced or backup files expose sensitive "
                "application data."
            ),
            questions=(
                "Are backup or config files reachable?",
                "Does a reachable file contain sensitive data?",
            ),
            hypothesis_patterns=(
                "{host} must not serve {file_class} to unauthenticated clients.",
            ),
            indicators=("extension variants", "backup suffixes", "config names"),
            methodology=(
                "Derive candidate names from observed files and technology.",
                "Request a small set of common backup and config paths.",
                "For any hit, confirm it contains sensitive data; a 200 with a "
                "generic page is not exposure.",
                "Record the exact path and a redacted excerpt.",
            ),
            expected=(
                "Backup and config files are not served",
                "Sensitive file content is served if vulnerable",
            ),
            evidence=(
                "request and status",
                "redacted content excerpt proving sensitivity",
            ),
            positive={"file": "sensitive backup/config content served"},
            negative={"file": "not found or no sensitive content"},
            invalid=("soft-404 returns 200 for everything",),
            false_positive=("a 200 soft-404 page is not a file",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CONF-04",
                    "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
                    "Check for old, backup, and unreferenced files that remain "
                    "reachable and may expose sensitive information about the "
                    "application or its users.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-530",
                    "https://cwe.mitre.org/data/definitions/530.html",
                    "Exposure of backup file to an unauthorized control sphere.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-CONFIG-05-METHODS",
            title="HTTP method and verb handling",
            description=(
                "Determine whether unsupported or alternate verbs reach handlers "
                "with weaker authorization."
            ),
            # Verb handling demonstrates function-level authorization (BFLA),
            # not an authentication-default/configuration mistake (MIS-06).
            class_ids=("AZ-02",),
            surface_ids=("SURF-API-REST",),
            root_cause_ids=("RC-AUTHZ-FUNCTION", "RC-CONFIGURATION"),
            impact_ids=("IMPACT-BOUNDARY-BYPASS", "IMPACT-DATA-MODIFICATION"),
            technologies=("http", "rest"),
            feature_kinds=("api", "resource"),
            preconditions=("a resource endpoint with method-based behaviour",),
            objective=(
                "Determine whether verb handling allows an action the resource "
                "should not permit."
            ),
            questions=(
                "Which verbs does the endpoint accept?",
                "Does an alternate verb bypass authorization or change meaning?",
            ),
            hypothesis_patterns=(
                "{endpoint} must apply the same authorization to every accepted verb.",
            ),
            indicators=("OPTIONS response", "Allow header", "override headers"),
            methodology=(
                "Record the allowed methods for the resource.",
                "Send each alternate verb and method-override header.",
                "Compare behaviour against the baseline authorized verb.",
                "Confirm any state change rather than trusting status alone.",
            ),
            expected=(
                "Unsupported verbs are rejected consistently",
                "An alternate verb performs an unauthorized action if vulnerable",
            ),
            evidence=(
                "allowed-method baseline",
                "alternate-verb request and effect",
            ),
            positive={"method": "alternate verb changed state or bypassed authz"},
            negative={"method": "verbs handled consistently"},
            invalid=("no method-dependent behaviour",),
            false_positive=("405 for an unsupported verb is correct behaviour",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CONF-06",
                    "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/05-HTTP_Methods",
                    "Enumerate and test the HTTP methods accepted by the "
                    "application to determine whether any method exposes "
                    "functionality or bypasses intended controls.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-650",
                    "https://cwe.mitre.org/data/definitions/650.html",
                    "Trusting HTTP permission methods on the server side: the "
                    "server assumes that any URI accessed with HTTP GET will not "
                    "cause a state change to the associated resource.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-19-MASS-ASSIGNMENT",
            title="Mass assignment and property authorization",
            description=(
                "Determine whether a client can write privileged object properties "
                "that the endpoint does not expose."
            ),
            class_ids=("AZ-05",),
            surface_ids=("SURF-API-REST",),
            root_cause_ids=("RC-AUTHZ-PROPERTY",),
            impact_ids=(
                "IMPACT-PRIVILEGE-ESCALATION",
                "IMPACT-DATA-MODIFICATION",
            ),
            technologies=("rest", "json"),
            feature_kinds=("profile", "account", "settings"),
            preconditions=(
                "an endpoint that binds request fields to an object",
                "a privileged property such as role or owner",
            ),
            objective=(
                "Determine whether unlisted properties can be written by the client."
            ),
            questions=(
                "Which properties does the endpoint accept from the client?",
                "Can a privileged property be added and persisted?",
            ),
            hypothesis_patterns=(
                "{endpoint} must bind only authorized properties to the object.",
            ),
            indicators=("JSON body with object fields", "role or owner field"),
            methodology=(
                "Capture a legitimate update and its accepted fields.",
                "Add a privileged property not present in the UI request.",
                "Re-read the object to confirm whether the property persisted.",
                "Confirm the effect on authorization or ownership.",
            ),
            expected=(
                "Only authorized properties are written",
                "Privileged property persists if vulnerable",
            ),
            evidence=(
                "baseline update",
                "extended-property update and re-read",
            ),
            positive={"assignment": "privileged property persisted"},
            negative={"assignment": "extra property ignored or rejected"},
            invalid=("no writable object",),
            false_positive=("confirm by re-reading the object",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-20",
                    "https://wstg.owasp.org/latest/11-Injection/19-Mass_Assignment",
                    "Test whether the application binds all client-supplied "
                    "parameters to an internal object, allowing modification of "
                    "properties the user should not control.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-915",
                    "https://cwe.mitre.org/data/definitions/915.html",
                    "Improperly controlled modification of dynamically-determined object attributes.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-21-PROTOTYPE-POLLUTION",
            title="Prototype pollution",
            description=(
                "Determine whether recursive object merging lets attacker input "
                "alter prototype state that reaches a client-side data-flow sink. "
                "This is a client-side data-flow technique: a merge alone is not "
                "impact, and the sink must be observed in a browser context."
            ),
            # INJ-10 is the client-side data-flow class this technique can observe.
            # INJ-05 (NoSQL injection) was removed: this methodology does not test
            # query semantics, only object/prototype state reaching a sink.
            class_ids=("INJ-10",),
            surface_ids=("SURF-API-REST", "SURF-WEB-UI"),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-CODE-EXECUTION", "IMPACT-BOUNDARY-BYPASS"),
            technologies=("javascript", "json"),
            feature_kinds=("settings", "merge", "config"),
            preconditions=(
                "an endpoint that merges or deep-assigns JSON input",
                "a sink that reads the polluted property",
            ),
            objective=(
                "Determine whether prototype or default object state can be "
                "modified by untrusted input and reach a security-relevant sink."
            ),
            questions=(
                "Is the input deep-merged into an object?",
                "Does a polluted property reach an authorization or code sink?",
            ),
            hypothesis_patterns=(
                "{endpoint} must not merge untrusted keys into prototype state.",
            ),
            indicators=("deep merge", "__proto__ or constructor key", "config object"),
            methodology=(
                "Identify endpoints that merge nested JSON.",
                "Send a nested object containing a prototype-style key and observe "
                "whether the merged result changes.",
                "Determine whether the polluted property reaches a sink; a merge "
                "alone is not impact.",
            ),
            expected=(
                "Prototype keys are ignored or rejected",
                "Polluted property reaches a sink if vulnerable",
            ),
            evidence=(
                "merge request and resulting object state",
                "sink observation",
            ),
            positive={"pollution": "prototype state changed and reached a sink"},
            negative={"pollution": "prototype keys ignored"},
            invalid=("no deep merge",),
            false_positive=("a stored literal key is not prototype pollution",),
            capabilities=("read_only_execution", "browser_context"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-22",
                    "https://wstg.owasp.org/latest/11-Injection/21-Prototype_Pollution",
                    "Test whether user-controllable input can modify an object's "
                    "prototype or default properties, and whether the modified "
                    "state influences application behaviour.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-1321",
                    "https://cwe.mitre.org/data/definitions/1321.html",
                    "Improperly controlled modification of object prototype attributes.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-11-CMDI",
            title="OS command injection",
            description=(
                "Determine whether untrusted input reaches an OS command "
                "interpreter, using safe echo-based evidence."
            ),
            class_ids=("INJ-06",),
            surface_ids=("SURF-API-REST", "SURF-FILE-PROCESSING"),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-CODE-EXECUTION",),
            technologies=("shell", "rest"),
            feature_kinds=("export", "convert", "diagnostic", "ping"),
            preconditions=(
                "a parameter that may reach a shell",
                "a safe observable marker",
            ),
            objective=(
                "Determine whether untrusted input is passed to an OS command "
                "interpreter."
            ),
            questions=(
                "Does a benign echo-style marker appear in output?",
                "Does a delimiter change the command's behaviour?",
            ),
            hypothesis_patterns=(
                "{endpoint} must pass {param} as an argument, not via a shell.",
            ),
            indicators=("filename or host argument", "conversion feature"),
            methodology=(
                "Send a benign value and record baseline output and timing.",
                "Append a benign echo-style marker using a delimiter and observe "
                "whether the marker appears.",
                "Prefer output-based confirmation over blind commands; never run "
                "destructive or outbound commands.",
                "Stop once command execution is demonstrated.",
            ),
            expected=(
                "Input is treated as a literal argument",
                "Marker output indicates command interpretation if vulnerable",
            ),
            evidence=(
                "baseline output",
                "marker command output",
            ),
            positive={"command": "echo marker executed by the server"},
            negative={"command": "no interpretation of the delimiter"},
            invalid=("feature does not accept input",),
            false_positive=("confirm the marker came from execution, not reflection",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-12",
                    "https://wstg.owasp.org/latest/11-Injection/11-Command_Injection",
                    "Assess whether user-controllable input is passed to an "
                    "operating system command interpreter, allowing execution of "
                    "unintended commands.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-78",
                    "https://cwe.mitre.org/data/definitions/78.html",
                    "Improper neutralization of special elements used in an OS command.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-05-LDAP",
            title="LDAP injection",
            description=(
                "Determine whether input changes LDAP filter semantics in an "
                "authentication or directory query."
            ),
            class_ids=("INJ-08",),
            surface_ids=("SURF-AUTH-FLOW", "SURF-API-REST"),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-BOUNDARY-BYPASS"),
            technologies=("ldap",),
            feature_kinds=("login", "directory", "search"),
            preconditions=(
                "a directory-backed login or search",
                "a baseline response for a known-absent account",
            ),
            objective=(
                "Determine whether LDAP filter syntax in input changes the query."
            ),
            questions=(
                "Does a wildcard or filter character change the result set?",
                "Does the authentication decision change with filter syntax?",
            ),
            hypothesis_patterns=(
                "{endpoint} must treat {param} as a literal filter value.",
            ),
            indicators=("directory search", "username lookup"),
            methodology=(
                "Record baseline results for a valid and an invalid identifier.",
                "Insert a filter metacharacter and observe whether the result set "
                "or authentication decision changes.",
                "Confirm the change is reproducible and not a generic error.",
            ),
            expected=(
                "Input is escaped and treated literally",
                "Result set or auth decision changes if vulnerable",
            ),
            evidence=(
                "baseline valid/invalid results",
                "metacharacter result",
            ),
            positive={"ldap": "filter semantics changed"},
            negative={"ldap": "escaped, no semantic change"},
            invalid=("no directory query",),
            false_positive=("a login error is not a filter change",),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-06",
                    "https://wstg.owasp.org/latest/11-Injection/05-LDAP_Injection",
                    # Reference stays as the v4.2 identifier: every WSTG
                    # reference in this file uses v4.2 numbering. The URL uses
                    # the current guide's v5 grouping, where LDAP is 11.5.
                    "Test whether untrusted input is incorporated into an LDAP "
                    "filter without adequate escaping, allowing the query "
                    "semantics or authentication result to be altered.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-90",
                    "https://cwe.mitre.org/data/definitions/90.html",
                    "Improper neutralization of special elements used in an LDAP query.",
                ),
            ),
        ),
        # ---------------- Identity lifecycle ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-IDNT-02-REGISTRATION",
            title="Registration and identity-lifecycle verification",
            description=(
                "Determine whether account creation, invitation, activation, and "
                "role assignment verify the actor and the claimed identity before "
                "the new identity can act."
            ),
            class_ids=("AUTH-07",),
            surface_ids=("SURF-AUTH-FLOW", "SURF-API-REST"),
            root_cause_ids=("RC-STATE-VALIDATION", "RC-TRUST-BOUNDARY"),
            impact_ids=("IMPACT-ACCOUNT-TAKEOVER", "IMPACT-PRIVILEGE-ESCALATION"),
            technologies=("http", "rest"),
            feature_kinds=("registration", "invitation", "activation", "account"),
            preconditions=(
                "an authorized registration or invitation flow",
                "an activation state observable in the workflow fixture",
            ),
            objective=(
                "Determine whether an identity can be created, invited, activated, "
                "or promoted without completing the required verification step."
            ),
            questions=(
                "Is activation required before the new identity can authenticate?",
                "Can the invitee, role, or tenant be changed after the invitation "
                "is issued?",
            ),
            hypothesis_patterns=(
                "Registration {step} must verify {claim} before the identity "
                "becomes active.",
            ),
            indicators=(
                "invitation identifier",
                "activation state field",
                "role or tenant chosen at signup",
            ),
            methodology=(
                "Record the intended lifecycle: create, verify, activate, assign "
                "role, invite, and deactivate, with the precondition for each.",
                "Create an identity through the authorized flow and stop before "
                "verification; record the exact state token and status returned.",
                "Attempt to authenticate and to use the pending identity's "
                "activation or invitation identifier before verification completes.",
                "Replay the activation step with a modified invitee, role, or "
                "tenant value and re-read the resulting identity.",
                "Compare each lifecycle state against the documented precondition "
                "instead of assuming a successful response proves activation.",
            ),
            expected=(
                "Pending identities cannot authenticate or act until verified",
                "A pending or altered identity becomes active if verification is "
                "skippable",
            ),
            evidence=(
                "lifecycle state after each step",
                "pre-verification authentication attempt",
                "identity re-read after a modified activation request",
            ),
            positive={
                "registration": "identity became active or changed role before "
                "verification"
            },
            negative={"registration": "pending identity stayed inactive and unprivileged"},
            invalid=(
                "the flow has no verification step",
                "the identity is intentionally pre-activated by an administrator",
            ),
            false_positive=(
                "confirm the new identity actually authenticated, not merely that "
                "the create call returned success",
                "rule out a session reused from another fixture identity",
            ),
            capabilities=(
                "read_only_execution",
                "two_account_contexts",
                "workflow_fixture",
            ),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-IDNT-02",
                    "https://wstg.owasp.org/latest/07-Identity_Management/02-User_Registration_Process",
                    "Assess the registration and account-provisioning process for "
                    "whether identity creation, verification, and activation "
                    "enforce the intended preconditions before an account can be "
                    "used.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-287",
                    "https://cwe.mitre.org/data/definitions/287.html",
                    "Improper authentication: an identity is treated as "
                    "authenticated without adequate proof.",
                ),
            ),
        ),
        # ---------------- Business logic: economics and concurrency ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSL-01-PRICE-MANIP",
            title="Client-controlled price, quantity, and transaction values",
            description=(
                "Determine whether economic values or computed totals are trusted "
                "from the client instead of being recalculated from server-side "
                "catalog state and rules."
            ),
            class_ids=("BL-02",),
            surface_ids=("SURF-WORKFLOW", "SURF-API-WORKFLOW"),
            root_cause_ids=("RC-STATE-VALIDATION", "RC-TRUST-BOUNDARY"),
            impact_ids=(
                "IMPACT-BUSINESS-VALUE-LOSS",
                "IMPACT-DATA-MODIFICATION",
            ),
            technologies=("rest", "json", "workflow"),
            feature_kinds=("checkout", "cart", "order", "quote", "refund"),
            preconditions=(
                "an authorized purchase or quote workflow fixture with a known price",
                "a server-side total observable before and after confirmation",
            ),
            objective=(
                "Determine whether price, quantity, currency, discount, or total is "
                "authoritative on the server for the resulting transaction."
            ),
            questions=(
                "Which amount, quantity, currency, or discount is accepted from "
                "the request?",
                "Does the server recompute the total from its own catalog and rules?",
            ),
            hypothesis_patterns=(
                "{workflow} must recompute {amount} from server-side state, not "
                "accept the client value.",
            ),
            indicators=(
                "total or price field in the request body",
                "quantity and unit price supplied separately",
                "discount or credit amount",
            ),
            methodology=(
                "Record the catalog price, tax, and total for a normal order in "
                "the authorized workflow fixture.",
                "Resubmit the confirmation step with one economic field changed at "
                "a time: unit price, quantity, currency, discount, or total.",
                "Re-read the resulting order and the amount actually charged "
                "rather than trusting the confirmation response.",
                "Repeat with a negative or zero quantity, and with a quantity that "
                "crosses an eligibility or discount threshold.",
                "Compare the stored total against the server's catalog calculation "
                "to decide whether the client value was used.",
            ),
            expected=(
                "Server total matches its own catalog and rules",
                "Stored total follows the submitted value if vulnerable",
            ),
            evidence=(
                "baseline order and computed total",
                "modified-value order and stored total",
                "catalog price used for comparison",
            ),
            positive={
                "price": "stored total or charged amount followed the client value"
            },
            negative={
                "price": "server recomputed and ignored or rejected the client value"
            },
            invalid=(
                "the workflow carries no economic value",
                "the client field is display-only and never read by the server",
            ),
            false_positive=(
                "a confirmation page echoing the old total is not evidence; re-read "
                "the stored order",
                "rounding inside the documented currency precision is not "
                "manipulation",
            ),
            capabilities=("read_only_execution", "workflow_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-01",
                    "https://wstg.owasp.org/latest/14-Business_Logic/01-Business_Logic_Data_Validation",
                    "Test whether business-logic data such as amounts, quantities, "
                    "and totals is validated server-side rather than trusted from "
                    "the client request.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-472",
                    "https://cwe.mitre.org/data/definitions/472.html",
                    "External control of assumed-immutable web parameter: the "
                    "application accepts a value it treats as fixed from the client.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSL-04-RACE",
            title="Concurrent-operation race conditions",
            description=(
                "Determine whether operations that individually respect an "
                "invariant can violate it when their check and effect interleave "
                "with another request."
            ),
            class_ids=("BL-03",),
            surface_ids=("SURF-WORKFLOW", "SURF-API-WORKFLOW"),
            root_cause_ids=("RC-RACE-ORDER", "RC-STATE-VALIDATION"),
            impact_ids=(
                "IMPACT-BUSINESS-VALUE-LOSS",
                "IMPACT-DATA-MODIFICATION",
            ),
            technologies=("rest", "workflow"),
            feature_kinds=("redeem", "transfer", "vote", "claim", "coupon"),
            preconditions=(
                "a single-use or quota-limited operation in the workflow fixture",
                "a way to resubmit the same operation with the same identity",
            ),
            objective=(
                "Determine whether concurrent submissions of one operation are "
                "serialized so the one-time or bounded invariant still holds."
            ),
            questions=(
                "Which operation consumes a one-time resource or quota?",
                "Does a second concurrent request observe the first request's effect?",
            ),
            hypothesis_patterns=(
                "{operation} must serialize concurrent attempts so {invariant} "
                "holds.",
            ),
            indicators=(
                "single-use token",
                "quota counter",
                "balance or stock field",
                "idempotency key",
            ),
            methodology=(
                "Identify an operation with a one-time or bounded effect and state "
                "the invariant it must preserve.",
                "Run the operation once and record the resulting counter, balance, "
                "or consumption state.",
                "Submit the same operation twice in immediate succession against "
                "the fixture and record both outcomes and the final state.",
                "Vary the interleaving so the second request starts before the "
                "first response is read.",
                "Compare the final state against the invariant; one success and one "
                "rejection is the expected serialized result.",
            ),
            expected=(
                "One operation consumes the resource once",
                "Both operations succeed and the final state exceeds the bound if "
                "vulnerable",
            ),
            evidence=(
                "single-operation baseline state",
                "paired-attempt responses and final state",
                "invariant definition",
            ),
            positive={"race": "final state violated the one-time or quota invariant"},
            negative={"race": "second attempt rejected and state unchanged"},
            invalid=(
                "the operation has no shared state",
                "the fixture serializes requests before the application sees them",
            ),
            false_positive=(
                "two success responses are not a violation unless the final state "
                "exceeds the bound",
                "a retried failed request is not a second successful consumption",
            ),
            capabilities=("read_only_execution", "workflow_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-04",
                    "https://wstg.owasp.org/latest/14-Business_Logic/04-Process_Timing",
                    "Assess whether differences in response timing disclose "
                    "information about the application's internal processing, and "
                    "whether a transaction can be left incomplete or abandoned at a "
                    "point the application treats as final.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-362",
                    "https://cwe.mitre.org/data/definitions/362.html",
                    "Concurrent execution using shared resources with improper "
                    "synchronization.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "race-conditions",
                    "https://portswigger.net/web-security/race-conditions",
                    "Race conditions arise when concurrent requests interleave "
                    "around a check and its effect, allowing a limit to be exceeded.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSL-03-TOCTOU",
            title="Time-of-check to time-of-use state change",
            description=(
                "Determine whether the state validated at a check is the same "
                "state the later protected action actually uses."
            ),
            class_ids=("BL-04",),
            surface_ids=("SURF-WORKFLOW", "SURF-API-WORKFLOW"),
            root_cause_ids=("RC-RACE-ORDER", "RC-STATE-VALIDATION"),
            impact_ids=(
                "IMPACT-PRIVILEGE-ESCALATION",
                "IMPACT-DATA-MODIFICATION",
            ),
            technologies=("rest", "workflow"),
            feature_kinds=("approval", "transfer", "permission_change", "scan"),
            preconditions=(
                "a two-step flow where a check precedes an effect",
                "a mutable value that both steps read",
            ),
            objective=(
                "Determine whether the value approved by a check can change before "
                "the action that relies on it executes."
            ),
            questions=(
                "Which value is checked in step one and used in step two?",
                "Can that value change after the check without invalidating it?",
            ),
            hypothesis_patterns=(
                "{workflow} must bind the checked value to the value used by "
                "{action}.",
            ),
            indicators=(
                "check endpoint followed by an action endpoint",
                "resource version or validator field",
                "permission or owner field read twice",
            ),
            methodology=(
                "Trace a flow where one step validates a value and a later step "
                "acts on it, and name both reads explicitly.",
                "Complete the check with a value the fixture permits and capture "
                "any token, version, or reference it returns.",
                "Change the underlying value through the authorized edit path "
                "before invoking the action.",
                "Invoke the action with the original check result and observe which "
                "version of the value it used.",
                "Re-read the resulting state to distinguish a stale display from an "
                "action taken on unchecked state.",
            ),
            expected=(
                "The action uses exactly the value the check approved",
                "The action uses the changed value if vulnerable",
            ),
            evidence=(
                "checked value and check result",
                "value after the authorized change",
                "action result and final state",
            ),
            positive={"toctou": "action used a value that was never checked"},
            negative={
                "toctou": "action rejected the stale check or revalidated current "
                "state"
            },
            invalid=(
                "the check and action read unrelated values",
                "no authorized path changes the value",
            ),
            false_positive=(
                "a stale page display is not a TOCTOU; confirm the action's effect",
                "a cached response can mimic a state change that did not occur",
            ),
            capabilities=("read_only_execution", "workflow_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-03",
                    "https://wstg.owasp.org/latest/14-Business_Logic/03-Integrity_Checks",
                    "Assess whether the application verifies that data used by a "
                    "later step is the same data it validated earlier, rather than "
                    "trusting hidden fields or a related record the client can edit.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-367",
                    "https://cwe.mitre.org/data/definitions/367.html",
                    "Time-of-check time-of-use race condition: the resource can "
                    "change between the check and its use.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSL-05-REPLAY",
            title="Replay and one-time token reuse",
            description=(
                "Determine whether a nonce, confirmation token, or completed "
                "operation can be replayed after it has served its purpose."
            ),
            class_ids=("BL-05",),
            surface_ids=("SURF-WORKFLOW", "SURF-API-WORKFLOW", "SURF-AUTH-FLOW"),
            root_cause_ids=("RC-TOKEN-BINDING", "RC-STATE-VALIDATION"),
            impact_ids=(
                "IMPACT-DATA-MODIFICATION",
                "IMPACT-BUSINESS-VALUE-LOSS",
            ),
            technologies=("rest", "workflow", "http"),
            feature_kinds=("confirmation", "transfer", "invitation", "verification"),
            preconditions=(
                "an operation that issues and consumes a one-time token",
                "the token obtainable through the authorized fixture",
            ),
            objective=(
                "Determine whether the token is single-use and bound to the "
                "operation and identity it was issued for."
            ),
            questions=(
                "Is the token invalidated after its first use?",
                "Is the token bound to the operation, amount, and identity?",
            ),
            hypothesis_patterns=(
                "{operation} must invalidate {token} after one use and bind it to "
                "its original parameters.",
            ),
            indicators=(
                "confirmation token",
                "idempotency key",
                "nonce in the request",
                "one-time link",
            ),
            methodology=(
                "Capture a token issued for a known operation and record its "
                "scope, amount, and identity.",
                "Complete the operation once and confirm the intended effect.",
                "Replay the identical request and check whether a second effect "
                "occurs.",
                "Replay the token against a different amount, recipient, or identity "
                "to test parameter binding.",
                "Report reuse only when a second effect is observable, not when the "
                "endpoint merely responds successfully.",
            ),
            expected=(
                "Token is consumed on first use and bound to its parameters",
                "A second effect occurs on replay if vulnerable",
            ),
            evidence=(
                "issued token and scope",
                "first-use effect",
                "replay attempt and second effect",
            ),
            positive={"replay": "a second state change followed token replay"},
            negative={"replay": "replay rejected or produced no additional effect"},
            invalid=(
                "the operation is intentionally repeatable",
                "the token is not intended to be one-time",
            ),
            false_positive=(
                "a success response with an idempotent no-op is not replay impact",
                "confirm the second effect in stored state",
            ),
            capabilities=(
                "read_only_execution",
                "workflow_fixture",
                "account_token_fixture",
            ),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-05",
                    "https://wstg.owasp.org/latest/14-Business_Logic/05-Number_of_Times_a_Function_Can_Be_Used_Limits",
                    "Test whether functions intended to be used a limited number of "
                    "times can be reused to obtain additional effects.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-294",
                    "https://cwe.mitre.org/data/definitions/294.html",
                    "Authentication bypass by capture-replay: a valid message or "
                    "token can be replayed to repeat an effect.",
                ),
            ),
        ),
        # ---------------- Browser redirects and origin trust ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-CLNT-04-OPEN-REDIRECT",
            title="Open redirect and untrusted destination",
            description=(
                "Determine whether a redirect destination supplied by the request "
                "is constrained to an allowed local destination."
            ),
            class_ids=("BRW-04",),
            surface_ids=(
                "SURF-WEB-UI",
                "SURF-BROWSER-PROTOCOL",
                "SURF-AUTH-FLOW",
            ),
            root_cause_ids=("RC-TRUST-BOUNDARY", "RC-INPUT-HANDLING"),
            impact_ids=("IMPACT-BOUNDARY-BYPASS", "IMPACT-DATA-DISCLOSURE"),
            technologies=("http", "html"),
            feature_kinds=("login", "logout", "redirect", "return_url"),
            preconditions=(
                "a parameter or field that selects a post-action destination",
                "a baseline that redirects to a known local path",
            ),
            objective=(
                "Determine whether a foreign destination is accepted for a "
                "redirect after decoding and normalization."
            ),
            questions=(
                "Which parameter selects the destination?",
                "Is the destination matched against an allowlist, or inspected "
                "only for substring patterns?",
            ),
            hypothesis_patterns=(
                "{endpoint} must resolve {redirect_param} to an allowed local "
                "destination.",
            ),
            indicators=(
                "return_url, next, redirect_uri, or continue parameter",
                "Location header",
                "meta refresh or script navigation",
            ),
            methodology=(
                "Record the baseline redirect with a known local destination and "
                "note the exact Location value.",
                "Substitute an external host in the destination parameter and "
                "compare the resulting Location header.",
                "Try alternate encodings of the same host: scheme-relative, mixed "
                "case, percent-encoded, and userinfo forms.",
                "Confirm where the redirect actually resolves, not merely whether "
                "the parameter was reflected in the body.",
                "Stop at demonstrating destination control; do not chain to a live "
                "third-party page.",
            ),
            expected=(
                "Destination remains local or is rejected",
                "Location points to the foreign host if vulnerable",
            ),
            evidence=(
                "baseline Location header",
                "foreign-destination Location header",
                "decoded destination",
            ),
            positive={"redirect": "Location resolved to a non-allowed destination"},
            negative={"redirect": "destination constrained or request rejected"},
            invalid=(
                "the parameter is display-only and never used for navigation",
                "the endpoint does not redirect",
            ),
            false_positive=(
                "reflection of the parameter in HTML is not a redirect",
                "a redirect to an error page is not destination control",
            ),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CLNT-04",
                    "https://wstg.owasp.org/latest/15-Client-side/04-Client-side_URL_Redirect",
                    "Test whether client-side redirect logic accepts an untrusted "
                    "destination, allowing the application to send users to an "
                    "arbitrary external site.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-601",
                    "https://cwe.mitre.org/data/definitions/601.html",
                    "URL redirection to untrusted site (open redirect).",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-CLNT-11-ORIGIN-REFERER",
            title="Origin and Referer trust",
            description=(
                "Determine whether a security decision relies on the "
                "browser-supplied Origin or Referer header without a value the "
                "client cannot choose."
            ),
            class_ids=("BRW-09",),
            surface_ids=(
                "SURF-BROWSER-PROTOCOL",
                "SURF-WEB-UI",
                "SURF-WS-SSE",
            ),
            root_cause_ids=("RC-TRUST-BOUNDARY", "RC-TOKEN-BINDING"),
            impact_ids=("IMPACT-BOUNDARY-BYPASS", "IMPACT-DATA-MODIFICATION"),
            technologies=("browser", "http"),
            feature_kinds=("postmessage", "websocket", "state_change", "callback"),
            preconditions=(
                "an endpoint or message handler that inspects Origin or Referer",
                "a baseline request from the intended origin",
            ),
            objective=(
                "Determine whether a foreign, suffixed, null, or absent origin is "
                "accepted as trusted."
            ),
            questions=(
                "Is the header compared exactly, by substring, or not at all?",
                "What happens when the header is absent or null?",
            ),
            hypothesis_patterns=(
                "{handler} must accept only the intended origin, not a header value "
                "any client can set.",
            ),
            indicators=(
                "Origin check",
                "Referer check",
                "postMessage handler",
                "WebSocket handshake",
            ),
            methodology=(
                "Identify each decision that reads Origin or Referer and record "
                "the accepted value in the baseline.",
                "Send the same request with a foreign origin, a suffixed origin on "
                "the same registrable domain, and a null origin.",
                "Send the request with the header omitted to see whether the check "
                "fails open.",
                "For message handlers, send the same payload from an allowed and a "
                "foreign origin and compare acceptance.",
                "Confirm the protected action occurred rather than only that the "
                "request was not rejected.",
            ),
            expected=(
                "Only the intended origin is accepted; absent headers fail closed",
                "A foreign or absent origin is accepted if vulnerable",
            ),
            evidence=(
                "baseline origin and response",
                "foreign, null, and absent origin attempts",
                "protected action result",
            ),
            positive={"origin": "foreign or absent origin accepted as trusted"},
            negative={"origin": "foreign, null, and absent origins rejected"},
            invalid=(
                "the header is logged but not used in a decision",
                "the check is backed by an unguessable per-session token",
            ),
            false_positive=(
                "CORS response headers alone are not an origin-trust bug; confirm "
                "the action",
                "a browser will not let script set Origin, so test only through an "
                "authorized client that can",
            ),
            capabilities=("read_only_execution", "session_lifecycle_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CLNT-11",
                    "https://wstg.owasp.org/latest/15-Client-side/10-Web_Messaging",
                    "Assess whether message handlers validate the origin of the "
                    "sender, and whether a foreign origin can influence the "
                    "receiving document.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-346",
                    "https://cwe.mitre.org/data/definitions/346.html",
                    "Origin validation error: the product does not verify that the "
                    "source of data or communication is valid.",
                ),
            ),
        ),
        # ---------------- Persisted content ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-02-STORED-XSS",
            title="Stored cross-site scripting across persistence and render",
            description=(
                "Determine whether content persisted by one request executes when "
                "a later request renders it to another reader."
            ),
            class_ids=("INJ-02",),
            surface_ids=("SURF-WEB-UI", "SURF-API-REST"),
            root_cause_ids=("RC-INPUT-HANDLING",),
            impact_ids=("IMPACT-CODE-EXECUTION", "IMPACT-DATA-DISCLOSURE"),
            technologies=("html", "javascript"),
            feature_kinds=("profile", "comment", "filename", "notification"),
            preconditions=(
                "a field that is persisted and later rendered",
                "a second read context that displays the stored value",
            ),
            objective=(
                "Determine whether persisted input is encoded for the context in "
                "which it is later rendered."
            ),
            questions=(
                "Where is the stored value rendered, and in which context?",
                "Is encoding applied on write, on read, or not at all?",
            ),
            hypothesis_patterns=(
                "{field} must be encoded for the context where it is later "
                "rendered to {reader}.",
            ),
            indicators=(
                "stored profile or comment field",
                "filename in a listing",
                "value rendered in an admin view",
            ),
            methodology=(
                "Store a unique alphanumeric marker in the field under test and "
                "locate every page that later displays it.",
                "Classify each render context: HTML body, attribute, URL, or script "
                "block.",
                "Store a context-appropriate benign markup marker and re-read the "
                "page as the second reader.",
                "Check whether the marker is encoded at output, and whether any "
                "sanitization happens on write, on read, or both.",
                "Confirm execution only in an authorized browser context; "
                "otherwise report the unencoded persistence as the observed effect.",
            ),
            expected=(
                "Stored marker is encoded for every render context",
                "Stored markup is rendered unencoded if vulnerable",
            ),
            evidence=(
                "write request and stored value",
                "second-reader response excerpt",
                "context classification",
            ),
            positive={
                "stored": "persisted markup rendered unencoded to a later reader"
            },
            negative={"stored": "value encoded or stripped at render"},
            invalid=(
                "the value is never rendered",
                "the second reader is the same request that wrote it",
            ),
            false_positive=(
                "input-side filtering that still renders on another page is not a "
                "fix",
                "an encoded marker in the write response says nothing about the "
                "read context",
            ),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-02",
                    "https://wstg.owasp.org/latest/11-Injection/02-Stored_Cross_Site_Scripting",
                    "Determine whether user-supplied content is stored and later "
                    "rendered to other users without appropriate encoding, so that "
                    "script executes in the later context.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-79",
                    "https://cwe.mitre.org/data/definitions/79.html",
                    "Improper neutralization of input during web page generation.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "xss",
                    "https://portswigger.net/web-security/cross-site-scripting",
                    "Stored cross-site scripting arises when data persisted by the "
                    "application is later included in a response without correct "
                    "encoding.",
                ),
            ),
        ),
        # ---------------- Configuration exposure ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-CONF-05-ADMIN-DEBUG",
            title="Debug and administrative interface exposure",
            description=(
                "Determine whether debug, diagnostic, or administrative interfaces "
                "are reachable from a context that should not have them."
            ),
            class_ids=("MIS-02",),
            surface_ids=("SURF-ADMIN-DEBUG", "SURF-WEB-UI"),
            root_cause_ids=("RC-CONFIGURATION", "RC-AUTHZ-FUNCTION"),
            impact_ids=(
                "IMPACT-DATA-DISCLOSURE",
                "IMPACT-PRIVILEGE-ESCALATION",
            ),
            technologies=("http", "html"),
            feature_kinds=("admin", "debug", "diagnostic", "console"),
            preconditions=(
                "an in-scope host with an administrative or diagnostic surface",
                "a low-privilege identity for comparison",
            ),
            objective=(
                "Determine whether debug and administrative functionality is "
                "protected by authorization rather than by an unlinked path."
            ),
            questions=(
                "Which debug or admin paths are reachable?",
                "Does a reachable response contain operational data or actions?",
            ),
            hypothesis_patterns=(
                "{path} must require administrative authorization in every "
                "environment.",
            ),
            indicators=(
                "stack trace",
                "environment dump",
                "admin console path",
                "diagnostic endpoint",
            ),
            methodology=(
                "Enumerate candidate debug and admin paths from observed routes, "
                "framework defaults, and linked assets.",
                "Request each path unauthenticated and as the low-privilege "
                "identity, recording status and body length.",
                "For any reachable path, classify the content: build metadata, "
                "configuration values, user data, or an action control.",
                "Attempt one read-only action the interface exposes to confirm it "
                "is functional rather than a static placeholder.",
                "Record the path and a redacted content sample; do not exercise "
                "destructive controls.",
            ),
            expected=(
                "Debug and admin paths require privileged authorization",
                "Operational content or actions are reachable if exposed",
            ),
            evidence=(
                "path inventory and responses",
                "identity context for each request",
                "redacted content sample",
            ),
            positive={
                "exposure": "debug or admin content reachable without privilege"
            },
            negative={"exposure": "denied or generic page for every identity"},
            invalid=(
                "the path returns a soft-404 for every name",
                "the interface is intentionally public documentation",
            ),
            false_positive=(
                "a login page for the admin console is not an exposed console",
                "a generic success response with no operational content is not "
                "exposure",
            ),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CONF-05",
                    "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/04-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
                    "Enumerate administrative and diagnostic interfaces and "
                    "determine whether they are reachable and whether access is "
                    "properly restricted.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-489",
                    "https://cwe.mitre.org/data/definitions/489.html",
                    "Active debug code left in a deployed product.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-CONF-11-CLOUD-STORAGE",
            title="Over-broad storage and cloud permissions",
            description=(
                "Determine whether a storage location or cloud resource grants "
                "read or write access beyond its intended principals."
            ),
            class_ids=("MIS-03",),
            surface_ids=("SURF-CLOUD-STORAGE", "SURF-FILE-RETRIEVAL"),
            root_cause_ids=("RC-CONFIGURATION", "RC-AUTHZ-OBJECT"),
            impact_ids=(
                "IMPACT-DATA-DISCLOSURE",
                "IMPACT-DATA-MODIFICATION",
            ),
            technologies=("cloud", "http", "storage"),
            feature_kinds=("bucket", "blob", "object", "backup"),
            preconditions=(
                "a storage location referenced by the application",
                "a controlled object whose access can be compared across identities",
            ),
            objective=(
                "Determine whether storage permissions follow least privilege for "
                "anonymous and low-privilege principals."
            ),
            questions=(
                "Can an unauthenticated client read or list the location?",
                "Does a low-privilege identity reach objects outside its prefix?",
            ),
            hypothesis_patterns=(
                "{storage_location} must deny anonymous and cross-owner access to "
                "{object}.",
            ),
            indicators=(
                "bucket or container URL",
                "signed URL parameters",
                "object key prefix",
                "ACL or policy response",
            ),
            methodology=(
                "Inventory storage references from application responses and "
                "configuration surfaces, without guessing unrelated accounts.",
                "Request the location and a known object anonymously and record "
                "status, listing behaviour, and body.",
                "Request an object under another owner's prefix with the "
                "low-privilege identity.",
                "Attempt one harmless write only where the program explicitly "
                "allows it; otherwise record read exposure only.",
                "Distinguish a CDN edge response from origin storage by comparing "
                "headers and object metadata.",
            ),
            expected=(
                "Anonymous and cross-owner access is denied",
                "Listing or object content is reachable if over-broad",
            ),
            evidence=(
                "anonymous and low-privilege requests",
                "object ownership and prefix",
                "response headers showing the serving layer",
            ),
            positive={
                "storage": "object content or listing reachable without the "
                "required principal"
            },
            negative={"storage": "access denied for anonymous and cross-owner requests"},
            invalid=(
                "the location is intentionally a public static asset bucket",
                "the response is a CDN cache of a public page",
            ),
            false_positive=(
                "a public website asset is not an over-broad bucket",
                "a signed URL issued to the tester is authorized access, not "
                "exposure",
            ),
            capabilities=("read_only_execution", "two_account_contexts"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CONF-11",
                    "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/09-Cloud_Storage",
                    "Assess cloud storage referenced by the application for "
                    "anonymous access and over-broad permissions on stored objects.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-732",
                    "https://cwe.mitre.org/data/definitions/732.html",
                    "Incorrect permission assignment for a critical resource.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-CONF-07-HEADER-POLICY",
            title="Browser security policy headers",
            description=(
                "Determine whether responses carrying sensitive content instruct "
                "the browser to enforce transport, framing, and content policies."
            ),
            class_ids=("MIS-04",),
            surface_ids=("SURF-WEB-UI", "SURF-BROWSER-PROTOCOL"),
            root_cause_ids=("RC-CONFIGURATION",),
            impact_ids=("IMPACT-BOUNDARY-BYPASS", "IMPACT-DATA-DISCLOSURE"),
            technologies=("http", "html"),
            feature_kinds=("login", "account", "page", "download"),
            preconditions=(
                "a response that carries authenticated or sensitive content",
                "the ability to compare headers across response classes",
            ),
            objective=(
                "Determine whether sensitive responses set the transport, framing, "
                "and content policies the browser relies on."
            ),
            questions=(
                "Which security headers are present on sensitive responses?",
                "Do headers appear on the page but not on the API, redirect, or "
                "error response?",
            ),
            hypothesis_patterns=(
                "{response_class} must set {policy_header} consistently for "
                "sensitive content.",
            ),
            indicators=(
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Frame-Options or frame-ancestors",
                "X-Content-Type-Options",
            ),
            methodology=(
                "Collect response headers for a representative set: HTML page, "
                "API response, redirect, error, and download.",
                "Record each security header and its value per response class.",
                "Look for inconsistency: policies present on the main page but "
                "absent on errors, redirects, or downloads.",
                "Assess only headers that change browser behaviour for the content "
                "observed; a missing header on a JSON 404 differs from one on a "
                "login page.",
                "State the concrete browser consequence, such as frameability or "
                "downgrade, rather than listing absent headers.",
            ),
            expected=(
                "Sensitive response classes carry consistent browser policies",
                "A policy is absent where the browser would enforce it if vulnerable",
            ),
            evidence=(
                "header capture per response class",
                "the content each response carries",
                "the intended browser consequence",
            ),
            positive={
                "headers": "a required browser policy is absent on sensitive content"
            },
            negative={
                "headers": "policies present and consistent across sensitive "
                "response classes"
            },
            invalid=(
                "the response is not rendered by a browser",
                "the header is set by an edge layer for one path by design",
            ),
            false_positive=(
                "header absence alone is not impact without the browser consequence",
                "duplicate or conflicting headers can weaken rather than strengthen "
                "a policy",
            ),
            capabilities=("read_only_execution",),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-CONF-07",
                    "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security",
                    "Verify that responses send a Strict-Transport-Security header "
                    "with an appropriate max-age so the browser enforces HTTPS for "
                    "the site on subsequent requests.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-693",
                    "https://cwe.mitre.org/data/definitions/693.html",
                    "Protection mechanism failure: a defense the browser relies on "
                    "is missing or not applied.",
                ),
            ),
        ),
        # ---------------- File and parser boundaries ----------------
        SourcedPlaybook(
            playbook_id="PB-WSTG-INPV-07-XXE",
            title="XML external entity resolution",
            description=(
                "Determine whether an XML parser resolves entity declarations in "
                "untrusted documents instead of rejecting them."
            ),
            class_ids=("SRF-02",),
            surface_ids=(
                "SURF-FILE-UPLOAD",
                "SURF-FILE-PROCESSING",
                "SURF-API-REST",
            ),
            root_cause_ids=("RC-PARSER-DIFFERENTIAL", "RC-INPUT-HANDLING"),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-CODE-EXECUTION"),
            technologies=("xml", "parser"),
            feature_kinds=("import", "upload", "soap", "feed"),
            preconditions=(
                "a feature that parses XML supplied by the client",
                "a local entity fixture whose resolution is observable in output",
            ),
            objective=(
                "Determine whether external entity declarations are resolved by "
                "the parser rather than rejected."
            ),
            questions=(
                "Does the parser resolve an entity declared in the document?",
                "Is the resolved value reflected in output or in an error?",
            ),
            hypothesis_patterns=(
                "{endpoint} must reject external entity declarations in "
                "{xml_input}.",
            ),
            indicators=(
                "XML request or upload",
                "DOCTYPE declaration",
                "parser error naming entities",
                "SOAP or feed import",
            ),
            methodology=(
                "Submit a well-formed XML document with a unique marker element "
                "and confirm the baseline is accepted.",
                "Add an internal entity declaration that references a local fixture "
                "file and observe whether the parsed output contains its synthetic "
                "content.",
                "Add a parameter entity and an external DTD reference separately to "
                "determine which constructs the parser allows.",
                "Compare a parser error, a resolved value, and a silently dropped "
                "entity; only a resolved value demonstrates resolution.",
                "Use only local file fixtures; do not direct the parser at any "
                "network destination.",
            ),
            expected=(
                "Entities are rejected or unresolved",
                "Synthetic local content is resolved into output if vulnerable",
            ),
            evidence=(
                "baseline XML accepted",
                "entity document and parsed output",
                "parser error text",
            ),
            positive={"xxe": "a locally declared entity resolved into output"},
            negative={"xxe": "entities rejected or resolved to nothing"},
            invalid=(
                "the feature does not parse XML",
                "the parser rejects all DOCTYPE declarations before parsing",
            ),
            false_positive=(
                "an error that merely names the entity is not resolution",
                "a reflected document body is not a resolved entity",
            ),
            capabilities=("read_only_execution", "file_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-INPV-07",
                    "https://wstg.owasp.org/latest/11-Injection/06-XML_Injection",
                    "Assess whether XML input is parsed such that entity or markup "
                    "declarations supplied by the client influence the parsed "
                    "document instead of being treated as data.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-611",
                    "https://cwe.mitre.org/data/definitions/611.html",
                    "Improper restriction of XML external entity reference.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "xxe",
                    "https://portswigger.net/web-security/xxe",
                    "XML external entity injection occurs when a parser processes "
                    "attacker-supplied entity declarations in an XML document.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-ATHZ-01-PATH-TRAVERSAL",
            title="Path traversal beyond the intended storage root",
            description=(
                "Determine whether a path value can escape the directory or object "
                "prefix the feature intends to serve."
            ),
            class_ids=("SRF-03",),
            surface_ids=(
                "SURF-FILE-RETRIEVAL",
                "SURF-FILE-PROCESSING",
                "SURF-API-REST",
            ),
            root_cause_ids=("RC-FILE-IDENTITY", "RC-INPUT-HANDLING"),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-DATA-MODIFICATION"),
            technologies=("filesystem", "http"),
            feature_kinds=("download", "attachment", "template", "export"),
            preconditions=(
                "a feature that maps a client value to a filesystem or object path",
                "a synthetic file fixture outside the intended root",
            ),
            objective=(
                "Determine whether path containment is enforced after decoding and "
                "normalization."
            ),
            questions=(
                "Which parameter becomes part of a path?",
                "Is the normalized value checked against the intended root?",
            ),
            hypothesis_patterns=(
                "{endpoint} must resolve {path_param} inside the intended root after "
                "normalization.",
            ),
            indicators=(
                "filename or path parameter",
                "download endpoint",
                "template name",
                "export path",
            ),
            methodology=(
                "Record the baseline request for a known file inside the intended "
                "root and capture the exact response.",
                "Substitute a traversal sequence that targets a synthetic file "
                "outside the root and observe the response.",
                "Repeat with encoded, double-encoded, and mixed-separator variants "
                "to test where normalization occurs.",
                "Compare content, length, and status against the baseline; a "
                "different error is not a read.",
                "Confirm the returned bytes match the synthetic fixture, not a "
                "generic error page or a cached baseline.",
            ),
            expected=(
                "Path stays inside the root or is rejected",
                "Synthetic out-of-root content is returned if vulnerable",
            ),
            evidence=(
                "baseline file response",
                "traversal attempt response",
                "synthetic fixture content match",
            ),
            positive={"path": "content outside the intended root was returned"},
            negative={"path": "traversal rejected or normalized inside the root"},
            invalid=(
                "the value does not become part of a path",
                "the target file does not exist in the fixture",
            ),
            false_positive=(
                "a success status with an error page is not a file read",
                "matching status without matching content proves nothing",
            ),
            capabilities=("read_only_execution", "file_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-ATHZ-01",
                    "https://wstg.owasp.org/latest/09-Authorization/01-Directory_Traversal_File_Include",
                    "Test whether path input can escape the intended directory and "
                    "retrieve files the application should not serve, including "
                    "after encoding and normalization.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-22",
                    "https://cwe.mitre.org/data/definitions/22.html",
                    "Improper limitation of a pathname to a restricted directory "
                    "(path traversal).",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "file-path-traversal",
                    "https://portswigger.net/web-security/file-path-traversal",
                    "Path traversal allows reading arbitrary files by manipulating "
                    "a path value that the application uses to locate content.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSL-08-FILE-UPLOAD",
            title="Upload authorization, type, and processing",
            description=(
                "Determine whether an uploaded file is authorized, constrained to "
                "the intended type, and stored where it cannot be executed or "
                "trusted."
            ),
            class_ids=("SRF-04",),
            surface_ids=("SURF-FILE-UPLOAD", "SURF-FILE-PROCESSING"),
            root_cause_ids=("RC-FILE-IDENTITY", "RC-AUTHZ-OBJECT"),
            impact_ids=("IMPACT-CODE-EXECUTION", "IMPACT-DATA-MODIFICATION"),
            technologies=("multipart", "http", "filesystem"),
            feature_kinds=("avatar", "attachment", "import", "document"),
            preconditions=(
                "an upload feature with a synthetic file fixture",
                "a retrieval path that shows where the file is stored and served",
            ),
            objective=(
                "Determine whether upload authorization, type validation, and "
                "storage location are enforced server-side."
            ),
            questions=(
                "Who may upload, and is that checked per object?",
                "Is the type validated by content, extension, or the declared header?",
            ),
            hypothesis_patterns=(
                "{upload_endpoint} must authorize the upload and constrain {file} to "
                "the intended type and location.",
            ),
            indicators=(
                "multipart form",
                "declared content type",
                "filename extension",
                "retrieval URL after upload",
            ),
            methodology=(
                "Upload a benign synthetic file through the authorized flow and "
                "record the stored name, location, and retrieval response.",
                "Repeat with a mismatched declared type and extension for the same "
                "synthetic content and compare acceptance.",
                "Retrieve the stored file and check whether it is served with an "
                "executable or inline content type.",
                "Attempt the upload with a second identity against an object the "
                "first identity owns to test upload authorization.",
                "Use only inert synthetic content; do not upload a webshell or any "
                "executable payload.",
            ),
            expected=(
                "Upload is authorized, type-constrained, and served safely",
                "A mismatched or unauthorized file is accepted if vulnerable",
            ),
            evidence=(
                "authorized upload and stored location",
                "mismatched-type upload result",
                "retrieval headers and content type",
            ),
            positive={
                "upload": "type or authorization constraint bypassed"
            },
            negative={"upload": "mismatched or unauthorized upload rejected"},
            invalid=(
                "the feature does not accept files",
                "the file is stored outside any retrieval path",
            ),
            false_positive=(
                "a renamed file still served as an attachment is not code execution",
                "client-side type checks alone do not show server enforcement",
            ),
            capabilities=(
                "read_only_execution",
                "file_fixture",
                "two_account_contexts",
            ),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-08",
                    "https://wstg.owasp.org/latest/14-Business_Logic/08-Upload_of_Unexpected_File_Types",
                    "Test whether the upload feature accepts file types it does not "
                    "expect and whether the type and authorization checks are "
                    "enforced server-side.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-434",
                    "https://cwe.mitre.org/data/definitions/434.html",
                    "Unrestricted upload of a file with a dangerous type.",
                ),
                SourceCitation(
                    PORTSWIGGER,
                    "file-upload",
                    "https://portswigger.net/web-security/file-upload",
                    "File upload vulnerabilities arise when a server accepts a file "
                    "without adequately validating its type or how it is stored and "
                    "served.",
                ),
            ),
        ),
        SourcedPlaybook(
            playbook_id="PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL",
            title="File processing and parser differential",
            description=(
                "Determine whether a file processor trusts the declared type or a "
                "single parser's view of a file over the bytes and embedded "
                "metadata it actually processes, so that two views of the same "
                "payload produce different stored, extracted, or rendered results."
            ),
            class_ids=("SRF-06",),
            surface_ids=("SURF-FILE-PROCESSING", "SURF-FILE-UPLOAD"),
            root_cause_ids=("RC-PARSER-DIFFERENTIAL",),
            impact_ids=("IMPACT-DATA-DISCLOSURE", "IMPACT-BOUNDARY-BYPASS"),
            technologies=("file", "parser", "metadata"),
            feature_kinds=("upload", "import", "convert", "thumbnail", "document"),
            preconditions=(
                "a feature that parses, converts, or extracts metadata from files",
                "a synthetic file fixture whose derived output is observable",
            ),
            objective=(
                "Determine whether the processor classifies a file from its "
                "declared type or from one parser's interpretation, and whether a "
                "second interpretation changes what is stored or rendered."
            ),
            questions=(
                "Which view of the file decides how it is processed: extension, "
                "declared content type, magic bytes, or parsed metadata?",
                "Do two byte-identical payloads with conflicting declarations "
                "produce different stored types, extracted fields, or previews?",
            ),
            hypothesis_patterns=(
                "{endpoint} must derive {file} processing from its bytes, not from "
                "the declared type or embedded metadata alone.",
            ),
            indicators=(
                "declared content type",
                "filename extension",
                "magic bytes",
                "EXIF or document metadata",
                "thumbnail or preview output",
            ),
            methodology=(
                "Submit one inert synthetic file through the authorized flow and "
                "record the stored name, detected type, extracted metadata, derived "
                "preview, and the content type served back on retrieval.",
                "Submit two byte-identical payloads that differ only in declared "
                "type and extension (for example one image declaration and one text "
                "declaration) and record whether each is accepted and how each is "
                "classified.",
                "Compare what the processor stored, extracted, and rendered for the "
                "pair: stored extension, detected MIME type, metadata fields, "
                "extracted text, and thumbnail. A processing difference caused only "
                "by the declaration is the differential.",
                "Embed a unique marker in an interpreted metadata field (EXIF "
                "comment, document property, or archive member name) and check "
                "whether the processor renders or follows it instead of escaping it "
                "as data.",
                "Check whether the derived preview or extracted content is served "
                "under a content type or filename that differs from the original "
                "file, since a second parser downstream may interpret it "
                "differently from the upload validator.",
                "Stop at the demonstrated difference; use only small inert synthetic "
                "fixtures and do not submit an executable payload, a live exploit "
                "document, or a decompression bomb.",
            ),
            expected=(
                "Both byte-identical payloads are processed according to their "
                "actual content and stored consistently",
                "Processing, stored type, or rendered metadata differs for the same "
                "bytes if the processor trusts the declaration",
            ),
            evidence=(
                "baseline file and its stored/extracted result",
                "byte-identical pair with conflicting declarations",
                "metadata marker and where it was rendered",
                "served content type for the derived output",
            ),
            positive={
                "parser": "two views of the same bytes produced different stored, "
                "extracted, or rendered results"
            },
            negative={
                "parser": "both declarations processed identically from file bytes"
            },
            invalid=(
                "the feature does not parse or convert files",
                "the declared type is never read by the server",
            ),
            false_positive=(
                "a rejected upload is not a differential; both views must be "
                "accepted and processed differently",
                "a client-side preview difference is not server processing",
            ),
            capabilities=("read_only_execution", "file_fixture"),
            citations=(
                SourceCitation(
                    WSTG,
                    "WSTG-BUSL-09",
                    "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files/",
                    "Assess whether validating the file type is sufficient: the "
                    "permitted formats and the way the server parses, extracts, or "
                    "renders file contents and metadata must also be reviewed, "
                    "because an accepted type can still be processed unsafely.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-436",
                    "https://cwe.mitre.org/data/definitions/436.html",
                    "Interpretation conflict: two components handle the same input "
                    "differently, so one acts on an incorrect view of the other's "
                    "state.",
                ),
                SourceCitation(
                    CWE,
                    "CWE-351",
                    "https://cwe.mitre.org/data/definitions/351.html",
                    "Insufficient type distinction: the product does not properly "
                    "distinguish between different types of elements, leading to "
                    "insecure behaviour.",
                ),
            ),
        ),
    ]


def citation_snapshot_content(citation: SourceCitation) -> str:
    """The local authored note stored for a citation.

    This is deliberately labelled as an authored summary. It is not a capture of
    the remote page, and calling it one would let a hash of our own text stand in
    for verification of someone else's.
    """
    return (
        f"[{citation.reference}] {citation.url}\n"
        "KIND: AUTHORED_SUMMARY (not a captured page)\n\n"
        f"{citation.excerpt}\n"
    )


def playbook_content(entry: SourcedPlaybook) -> dict[str, Any]:
    """Build the Playbook content body, excluding source hashes.

    Source hashes are filled in by the importer after snapshots are stored, so a
    playbook can never be created without its captured provenance.
    """
    return {
        "title": entry.title,
        "description": entry.description,
        "vulnerability_class_ids": list(entry.class_ids),
        "attack_surface_ids": list(entry.surface_ids),
        "root_cause_ids": list(entry.root_cause_ids),
        "impact_ids": list(entry.impact_ids),
        "applicability": {
            "technologies": list(entry.technologies),
            "feature_kinds": list(entry.feature_kinds),
        },
        "preconditions": list(entry.preconditions),
        "security_objective": entry.objective,
        "research_questions": list(entry.questions),
        "hypothesis_patterns": list(entry.hypothesis_patterns),
        "indicators": list(entry.indicators),
        "methodology": list(entry.methodology),
        "expected_observations": list(entry.expected),
        "evidence_requirements": list(entry.evidence),
        "positive_conditions": dict(entry.positive),
        "negative_conditions": dict(entry.negative),
        "invalid_conditions": list(entry.invalid),
        "false_positive_checks": list(entry.false_positive),
        "required_capabilities": list(entry.capabilities),
        "safety": {
            "risk": entry.risk,
            "approval_required": entry.risk != "LOW",
            "mock_only": True,
        },
        "stop_conditions": [
            "policy deny",
            "missing required context",
            "demonstrated effect reached",
        ],
        "dependencies": [],
        "conflicts": [],
        "sources": [],
        "provenance": {
            "author": "zetsu-sourced-playbooks",
            "status": "DRAFT_NOT_REVIEWED",
            "derivation": "authored adaptation of the cited public methodology",
        },
    }


__all__ = [
    "CWE",
    "PORTSWIGGER",
    "SourcedPlaybook",
    "SourceCitation",
    "WSTG",
    "citation_snapshot_content",
    "playbook_content",
    "sourced_playbooks",
]
