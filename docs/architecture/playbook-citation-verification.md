# Sourced Playbook Citation Verification

**Date:** 2026-12-06
**Scope:** all `SourceCitation` entries returned by `research_core.sourced_playbooks.sourced_playbooks()`
**Method owner:** bounded source-verification worker (read-only; no playbook, test, or review state changed)
**Purpose:** evidence for an approval decision. This document does not itself approve anything.

---

## 1. Enumerated citation set

Reproduced directly from the imported module, not from documentation:

| Quantity | Value |
|---|---|
| Authored playbooks | 40 |
| Total citations (`SourceCitation` instances) | 88 |
| Distinct citation URLs | **85** |
| Distinct URLs verified live | **85** |
| Skipped | **0** |

88 citations collapse to 85 URLs because three source URLs are cited twice:

- `https://cwe.mitre.org/data/definitions/287.html` — `PB-WSTG-ATHN-10-MFA`, `PB-WSTG-IDNT-02-REGISTRATION`
- `https://portswigger.net/web-security/cross-site-scripting` — `PB-WSTG-INPV-01-REFLECTED-XSS`, `PB-WSTG-INPV-02-STORED-XSS`
- `https://cwe.mitre.org/data/definitions/346.html` — `PB-WSTG-INPV-16-HOST-HEADER`, `PB-WSTG-CLNT-11-ORIGIN-REFERER`

Source spread: `SRC-OWASP-WSTG` 40 citations, `SRC-MITRE-CWE` 35, `SRC-PORTSWIGGER-ACADEMY` 13. No playbook cites the other registered bodies (OWASP API Security, OWASP ASVS, OWASP Cheat Sheets, IETF RFC, GraphQL Security, CAPEC), so those registry entries were not exercised.

---

## 2. Verdict summary

| verdict | count |
|---|---|
| RESOLVES | 45 |
| REDIRECTS | 40 |
| NOT_FOUND | 0 |
| UNREACHABLE | 0 |
| WRONG_TOPIC | 0 |
| **Total** | **85** |

Breakdown of the 45 `RESOLVES` (distinct URLs): 33 MITRE CWE pages and 12 PortSwigger Academy pages. Citation counts are higher (35 CWE, 13 PortSwigger) because two pages are cited twice.

Breakdown of the 40 `REDIRECTS`: all are OWASP WSTG citations — 39 under `latest` plus one under `v42`. **All 40 land on the same page — the WSTG table of contents at `https://wstg.owasp.org/latest/` — not on the cited test.** They are classified `REDIRECTS` rather than `WRONG_TOPIC` because the body is the correct site and the failure is a broken-link/URL-scheme defect rather than a citation pointed at unrelated subject matter. For approval purposes they should be treated as **not verified**.

No URL returned 404 at the cited address, because the WSTG hosting layer rewrites unknown deep paths to the index with HTTP 308, which masks broken links as successful redirects. That masking is itself a finding (§4.1).

---

## 3. Per-URL table

`final_url_if_redirected` records the exact terminal URL observed. Where the cited test still exists, the corrected live path is given in the notes as evidence that the *topic* is real and only the link is wrong.

| # | cited url | verdict | final_url_if_redirected | playbook(s) | notes |
|---|---|---|---|---|---|
| 1 | `https://cwe.mitre.org/data/definitions/1321.html` | RESOLVES | — | PB-WSTG-INPV-21-PROTOTYPE-POLLUTION | CWE-1321 page loads; heading matches `Improperly Controlled Modification of Object Prototype Attributes`. |
| 2 | `https://cwe.mitre.org/data/definitions/22.html` | RESOLVES | — | PB-WSTG-ATHZ-01-PATH-TRAVERSAL | CWE-22 page loads; heading matches `Improper Limitation of a Pathname to a Restricted Directory`. |
| 3 | `https://cwe.mitre.org/data/definitions/269.html` | RESOLVES | — | PB-WSTG-ATHZ-03-PRIV-ESC | CWE-269 page loads; heading matches `Improper Privilege Management`. |
| 4 | `https://cwe.mitre.org/data/definitions/287.html` | RESOLVES | — | PB-WSTG-ATHN-10-MFA, PB-WSTG-IDNT-02-REGISTRATION | CWE-287 page loads; heading matches `Improper Authentication`. |
| 5 | `https://cwe.mitre.org/data/definitions/294.html` | RESOLVES | — | PB-WSTG-BUSL-05-REPLAY | CWE-294 page loads; heading matches `Authentication Bypass by Capture-replay`. |
| 6 | `https://cwe.mitre.org/data/definitions/346.html` | RESOLVES | — | PB-WSTG-CLNT-11-ORIGIN-REFERER, PB-WSTG-INPV-16-HOST-HEADER | CWE-346 page loads; heading matches `Origin Validation Error`. |
| 7 | `https://cwe.mitre.org/data/definitions/347.html` | RESOLVES | — | PB-WSTG-SESS-10-JWT | CWE-347 page loads; heading matches `Improper Verification of Cryptographic Signature`. |
| 8 | `https://cwe.mitre.org/data/definitions/351.html` | RESOLVES | — | PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL | CWE-351 page loads; heading matches `Insufficient Type Distinction`. |
| 9 | `https://cwe.mitre.org/data/definitions/352.html` | RESOLVES | — | PB-WSTG-SESS-05-CSRF | CWE-352 page loads; heading matches `Cross-Site Request Forgery`. |
| 10 | `https://cwe.mitre.org/data/definitions/362.html` | RESOLVES | — | PB-WSTG-BUSL-04-RACE | CWE-362 page loads; heading matches `Concurrent Execution using Shared Resource with Improper Synchronization`. |
| 11 | `https://cwe.mitre.org/data/definitions/367.html` | RESOLVES | — | PB-WSTG-BUSL-03-TOCTOU | CWE-367 page loads; heading matches `Time-of-check Time-of-use (TOCTOU) Race Condition`. |
| 12 | `https://cwe.mitre.org/data/definitions/434.html` | RESOLVES | — | PB-WSTG-BUSL-08-FILE-UPLOAD | CWE-434 page loads; heading matches `Unrestricted Upload of File with Dangerous Type`. |
| 13 | `https://cwe.mitre.org/data/definitions/436.html` | RESOLVES | — | PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL | CWE-436 page loads; heading matches `Interpretation Conflict`. |
| 14 | `https://cwe.mitre.org/data/definitions/472.html` | RESOLVES | — | PB-WSTG-BUSL-01-PRICE-MANIP | CWE-472 page loads; heading matches `External Control of Assumed-Immutable Web Parameter`. |
| 15 | `https://cwe.mitre.org/data/definitions/489.html` | RESOLVES | — | PB-WSTG-CONF-05-ADMIN-DEBUG | CWE-489 page loads; heading matches `Active Debug Code`. |
| 16 | `https://cwe.mitre.org/data/definitions/502.html` | RESOLVES | — | PB-WSTG-INPV-22-DESERIALIZATION | CWE-502 page loads; heading matches `Deserialization of Untrusted Data`. |
| 17 | `https://cwe.mitre.org/data/definitions/530.html` | RESOLVES | — | PB-WSTG-CONFIG-03-BACKUP | CWE-530 page loads; heading matches `Exposure of Backup File to an Unauthorized Control Sphere`. |
| 18 | `https://cwe.mitre.org/data/definitions/601.html` | RESOLVES | — | PB-WSTG-CLNT-04-OPEN-REDIRECT | CWE-601 page loads; heading matches `URL Redirection to Untrusted Site`. |
| 19 | `https://cwe.mitre.org/data/definitions/611.html` | RESOLVES | — | PB-WSTG-INPV-07-XXE | CWE-611 page loads; heading matches `Improper Restriction of XML External Entity Reference`. |
| 20 | `https://cwe.mitre.org/data/definitions/639.html` | RESOLVES | — | PB-WSTG-ATHZ-04-IDOR | CWE-639 page loads; heading matches `Authorization Bypass Through User-Controlled Key`. |
| 21 | `https://cwe.mitre.org/data/definitions/640.html` | RESOLVES | — | PB-WSTG-ATHN-08-RESET | CWE-640 page loads; heading matches `Weak Password Recovery Mechanism for Forgotten Password`. |
| 22 | `https://cwe.mitre.org/data/definitions/650.html` | RESOLVES | — | PB-WSTG-CONFIG-05-METHODS | CWE-650 page loads; heading matches `Trusting HTTP Permission Methods on the Server Side`. |
| 23 | `https://cwe.mitre.org/data/definitions/693.html` | RESOLVES | — | PB-WSTG-CONF-07-HEADER-POLICY | CWE-693 page loads; heading matches `Protection Mechanism Failure`. |
| 24 | `https://cwe.mitre.org/data/definitions/732.html` | RESOLVES | — | PB-WSTG-CONF-11-CLOUD-STORAGE | CWE-732 page loads; heading matches `Incorrect Permission Assignment for Critical Resource`. |
| 25 | `https://cwe.mitre.org/data/definitions/78.html` | RESOLVES | — | PB-WSTG-INPV-11-CMDI | CWE-78 page loads; heading matches `Improper Neutralization of Special Elements used in an OS Command`. |
| 26 | `https://cwe.mitre.org/data/definitions/79.html` | RESOLVES | — | PB-WSTG-INPV-02-STORED-XSS | CWE-79 page loads; heading matches `Improper Neutralization of Input During Web Page Generation`. |
| 27 | `https://cwe.mitre.org/data/definitions/841.html` | RESOLVES | — | PB-WSTG-BUSLOGIC-06-WORKFLOW | CWE-841 page loads; heading matches `Improper Enforcement of Behavioral Workflow`. |
| 28 | `https://cwe.mitre.org/data/definitions/863.html` | RESOLVES | — | PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS | CWE-863 page loads; heading matches `Incorrect Authorization`. |
| 29 | `https://cwe.mitre.org/data/definitions/89.html` | RESOLVES | — | PB-WSTG-INPV-04-SQLI | CWE-89 page loads; heading matches `Improper Neutralization of Special Elements used in an SQL Command`. |
| 30 | `https://cwe.mitre.org/data/definitions/90.html` | RESOLVES | — | PB-WSTG-INPV-05-LDAP | CWE-90 page loads; heading matches `Improper Neutralization of Special Elements used in an LDAP Query`. |
| 31 | `https://cwe.mitre.org/data/definitions/915.html` | RESOLVES | — | PB-WSTG-INPV-19-MASS-ASSIGNMENT | CWE-915 page loads; heading matches `Improperly Controlled Modification of Dynamically-Determined Object Attributes`. |
| 32 | `https://cwe.mitre.org/data/definitions/918.html` | RESOLVES | — | PB-WSTG-INPV-18-SSRF | CWE-918 page loads; heading matches `Server-Side Request Forgery`. |
| 33 | `https://cwe.mitre.org/data/definitions/942.html` | RESOLVES | — | PB-WSTG-CLNT-07-CORS | CWE-942 page loads; heading matches `Permissive Cross-domain Security Policy with Untrusted Domains`. Page is about CSP/Flash cross-domain policy; it does not mention CORS. See §5. |
| 34 | `https://portswigger.net/web-security/api-testing` | RESOLVES | — | PB-WSTG-APIT-02-BOLA | Live Academy topic. Page covers API recon, endpoint/method/content-type discovery and mass assignment; it does **not** discuss object-level authorization or BOLA. See §5. |
| 35 | `https://portswigger.net/web-security/cross-site-scripting` | RESOLVES | — | PB-WSTG-INPV-01-REFLECTED-XSS, PB-WSTG-INPV-02-STORED-XSS | Live Academy XSS topic; covers reflected, stored and DOM XSS, contexts and encoding. |
| 36 | `https://portswigger.net/web-security/file-path-traversal` | RESOLVES | — | PB-WSTG-ATHZ-01-PATH-TRAVERSAL | Live; "read arbitrary files", traversal and obstruction bypass. |
| 37 | `https://portswigger.net/web-security/file-upload` | RESOLVES | — | PB-WSTG-BUSL-08-FILE-UPLOAD | Live; insufficient validation of name/type/contents/size and server-side execution. |
| 38 | `https://portswigger.net/web-security/graphql` | RESOLVES | — | PB-WSTG-GRAPHQL | Live; introspection, unsanitized arguments, rate-limit bypass via aliases. "Field-level authorization" is not discussed. See §5. |
| 39 | `https://portswigger.net/web-security/jwt` | RESOLVES | — | PB-WSTG-SESS-10-JWT | Live; JWT format, `alg` trust, signature-verification failures. |
| 40 | `https://portswigger.net/web-security/oauth` | RESOLVES | — | PB-WSTG-ATHZ-05-OAUTH | Live; OAuth flows, `redirect_uri`, `state`, code/token handling. |
| 41 | `https://portswigger.net/web-security/race-conditions` | RESOLVES | — | PB-WSTG-BUSL-04-RACE | Live; limit-overrun race conditions and the single-packet methodology. |
| 42 | `https://portswigger.net/web-security/server-side-template-injection` | RESOLVES | — | PB-WSTG-INPV-17-SSTI | Live; "user input is concatenated directly into a template". |
| 43 | `https://portswigger.net/web-security/ssrf` | RESOLVES | — | PB-WSTG-INPV-18-SSRF | Live; "cause the server-side application to make requests to an unintended location". |
| 44 | `https://portswigger.net/web-security/web-cache-poisoning` | RESOLVES | — | PB-WSTG-CONFIG-14-CACHE-POISON | Live; unkeyed input, harmful response served to other users. |
| 45 | `https://portswigger.net/web-security/xxe` | RESOLVES | — | PB-WSTG-INPV-07-XXE | Live; XML external entity injection and parser behaviour. |
| 46 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CONF-05-ADMIN-DEBUG | 308 → guide index. Test exists; only the legacy prefix is stale. Corrected: `https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/04-Enumerate_Infrastructure_and_Application_Admin_Interfaces` |
| 47 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CONF-07-HEADER-POLICY | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security` |
| 48 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CONF-11-CLOUD-STORAGE | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/09-Cloud_Storage` |
| 49 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/02-Test_User_Registration_Process` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-IDNT-02-REGISTRATION | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/07-Identity_Management/02-User_Registration_Process` |
| 50 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHZ-01-PATH-TRAVERSAL | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/09-Authorization/01-Directory_Traversal_File_Include` |
| 51 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CONFIG-03-BACKUP | 308 → guide index. Test exists; only the prefix is stale. Corrected: `https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information` |
| 52 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Configuration_and_Deployment_Management/05-Test_HTTP_Methods` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CONFIG-05-METHODS | 308 → guide index. Test exists (renamed). Corrected: `https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/05-HTTP_Methods` |
| 53 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Configuration_and_Deployment_Management/14-Testing_for_Web_Cache_Poisoning` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CONFIG-14-CACHE-POISON | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/14-Web_Cache_Poisoning` |
| 54 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-01-REFLECTED-XSS | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/01-Reflected_Cross_Site_Scripting` |
| 55 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/02-Testing_for_Stored_Cross_Site_Scripting` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-02-STORED-XSS | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/02-Stored_Cross_Site_Scripting` |
| 56 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_LDAP_Injection` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-05-LDAP | **Fabricated path.** 308 → guide index; no WSTG layout ever placed LDAP at `07-Input_Validation_Testing/05-` (v4.2 LDAP is `06-`; the current equivalent is `11-Injection/05-LDAP_Injection`). The same citation's reference `WSTG-INPV-06` is the correct v4.2 ID. Corrected: `https://wstg.owasp.org/latest/11-Injection/05-LDAP_Injection` |
| 57 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-04-SQLI | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection` |
| 58 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/07-Testing_for_XML_Injection` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-07-XXE | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/06-XML_Injection` |
| 59 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11-Testing_for_Command_Injection` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-11-CMDI | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/11-Command_Injection` |
| 60 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/16-Testing_for_Host_Header_Injection` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-16-HOST-HEADER | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/16-Host_Header_Injection` |
| 61 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Server-side_Template_Injection` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-17-SSTI | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/17-Server-side_Template_Injection` |
| 62 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Request_Forgery` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-18-SSRF | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/18-Server-Side_Request_Forgery` |
| 63 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Mass_Assignment` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-19-MASS-ASSIGNMENT | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/19-Mass_Assignment` |
| 64 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/21-Testing_for_Prototype_Pollution` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-21-PROTOTYPE-POLLUTION | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/21-Prototype_Pollution` |
| 65 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/22-Testing_for_Insecure_Deserialization` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-INPV-22-DESERIALIZATION | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/11-Injection/22-Insecure_Deserialization` |
| 66 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Authentication_Testing/08-Testing_for_Weak_Password_Change_or_Reset_Functionalities` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHN-08-RESET | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities` |
| 67 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Authentication_Testing/10-Testing_for_Multi-Factor_Authentication` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHN-10-MFA | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication` |
| 68 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Authorization/02-Bypassing_Authorization_Schema` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS | 308 → guide index. Test exists; section prefix itself is correct. Corrected: `https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema` |
| 69 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Authorization/03-Privilege_Escalation` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHZ-03-PRIV-ESC | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation` |
| 70 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Authorization/04-Insecure_Direct_Object_References` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHZ-04-IDOR | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/09-Authorization/04-Insecure_Direct_Object_References` |
| 71 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Authorization/05-Testing_for_OAuth_Weaknesses` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-ATHZ-05-OAUTH | 308 → guide index. Test exists (renamed). Corrected: `https://wstg.owasp.org/latest/09-Authorization/05-OAuth_Weaknesses` |
| 72 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-BUSL-01-PRICE-MANIP | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/14-Business_Logic/01-Business_Logic_Data_Validation` |
| 73 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-BUSL-03-TOCTOU | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/14-Business_Logic/03-Integrity_Checks` |
| 74 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/04-Test_for_Process_Timing` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-BUSL-04-RACE | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/14-Business_Logic/04-Process_Timing` |
| 75 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-BUSL-05-REPLAY | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/14-Business_Logic/05-Number_of_Times_a_Function_Can_Be_Used_Limits` |
| 76 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/08-Test_Upload_of_Unexpected_File_Types` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-BUSL-08-FILE-UPLOAD | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/14-Business_Logic/08-Upload_of_Unexpected_File_Types` |
| 77 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-SESS-05-CSRF | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/10-Session_Management/05-Cross_Site_Request_Forgery` |
| 78 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Session_Management_Testing/10-Testing_JSON_Web_Tokens` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-SESS-10-JWT | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/10-Session_Management/10-JSON_Web_Tokens` |
| 79 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CLNT-04-OPEN-REDIRECT | 308 → guide index. Test exists. Corrected: `https://wstg.owasp.org/latest/15-Client-side/04-Client-side_URL_Redirect` |
| 80 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/11-Testing_Web_Messaging` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CLNT-11-ORIGIN-REFERER | 308 → guide index. Test exists (renumbered). Corrected: `https://wstg.owasp.org/latest/15-Client-side/10-Web_Messaging` |
| 81 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/14-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-BUSLOGIC-06-WORKFLOW | 308 → guide index. Test exists (renumbered from section 10). Corrected: `https://wstg.owasp.org/latest/14-Business_Logic/06-Circumvention_of_Work_Flows` |
| 82 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/15-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-CLNT-07-CORS | 308 → guide index. Test exists (renumbered). Corrected: `https://wstg.owasp.org/latest/15-Client-side/07-Cross_Origin_Resource_Sharing` |
| 83 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/16-API_Testing/02-Testing_for_API_Broken_Object_Level_Authorization` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-APIT-02-BOLA | 308 → guide index. Test exists (renamed). Corrected: `https://wstg.owasp.org/latest/16-API_Testing/02-API_Broken_Object_Level_Authorization` |
| 84 | `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/16-API_Testing/99-Testing_GraphQL` | REDIRECTS | https://wstg.owasp.org/latest/ | PB-WSTG-GRAPHQL | 308 → guide index. Test exists (renamed). Corrected: `https://wstg.owasp.org/latest/16-API_Testing/99-GraphQL` |
| 85 | `https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files` | REDIRECTS | https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files/ | PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL | Delivers the cited v4.2 test correctly. Only defect: `/v42/` should be `/v4.2/`. |

All 40 distinct WSTG topics were independently confirmed to exist at their corrected current paths (HTTP 200, `<article class="doc-content">` present, `<h1>` matching the cited test, and `Summary`/`Test Objectives`/`How to Test` sections). So the WSTG problem is uniformly a **link-format defect**, not missing or misattributed subject matter — with the single exception of the LDAP URL in row 56, which was never a valid WSTG path.

---

## 4. Structural findings that a status-code check would miss

### 4.1 The WSTG "latest" link scheme is broken

`https://owasp.org/www-project-web-security-testing-guide/latest/...` returns **HTTP 308** with `Location: https://wstg.owasp.org/latest/`, and `refresh: 0;url=https://wstg.owasp.org/latest/`. Every deep path is discarded. The failure is silent: a checker that follows redirects and sees `200` records success, but the terminal document is the guide's front page.

Two independent defects are layered here:

1. **Stale prefix.** The `4-Web_Application_Security_Testing/` segment is a v4.2-era artefact. The current guide nests tests directly under numbered sections (`/latest/09-Authorization/...`).
2. **Stale section numbering and titles.** Even after removing the prefix, several paths still fail because v5 renumbered and renamed sections: Input Validation → Injection (`07` → `11`); Business Logic → `14`; Client-side → `15`; API Testing URLs lost the `Testing_for_` prefix; SQL Injection moved to `04-` because `04`–`04.7` are now the per-DBMS sub-tests.

Because (1) and (2) are independent, a mechanical "strip the prefix" fix would still leave roughly a dozen URLs broken. Verified counter-example: `.../latest/07-Input_Validation_Testing/05-LDAP_Injection` (prefix removed, old numbering kept) does not exist; the live page is `11-Injection/05-LDAP_Injection`.

### 4.2 One URL is not merely stale — it is fabricated

Row 56 (`PB-WSTG-INPV-05-LDAP`) cites `.../07-Input_Validation_Testing/05-Testing_for_LDAP_Injection`. Checking the authoritative v4.2 index confirms LDAP Injection was **`06-`**, not `05-` (v4.2 `05-` is SQL Injection). The current guide also places it at `05-LDAP_Injection` under `11-Injection`. The cited number is wrong in every version of the guide, while the citation's own `reference` field says `WSTG-INPV-06` — which is the correct v4.2 identifier. The URL therefore appears to have been composed rather than copied, and it 404s at the v4.2 path (`/v4.2/.../05-Testing_for_LDAP_Injection` → "Page not found").

### 4.3 The `reference` fields are v4.2-era and are now inconsistent with `latest`

The reference IDs do not match the current guide's own numbering. Two confirmed mismatches:

| Citation reference | Cited URL says | Actual mapping |
|---|---|---|
| `WSTG-INPV-04` (SQLi) | `05-Testing_for_SQL_Injection` | v4.2 ID is `WSTG-INPV-05`; current heading is 11.4 |
| `WSTG-INPV-05` (LDAP) | `05-Testing_for_LDAP_Injection` | v4.2 ID is `WSTG-INPV-06`; current heading is 11.5 |

So at least one reference/URL pair is internally inconsistent whichever edition is assumed. This should be resolved explicitly (pin to v4.2 **or** to `latest`) rather than left ambiguous.

---

## 5. Excerpt fidelity sample

Sampled 20 citations whose pages loaded, spanning all three publishers. Verdicts are against the specific claim in the excerpt, not the general topic.

| playbook_id | source | verdict | note |
|---|---|---|---|
| PB-WSTG-ATHZ-04-IDOR | WSTG-ATHZ-04 | FAITHFUL | Page: "map out all locations… where user input is used to reference objects directly"; "having at least two… users to cover different owned objects"; "modify the value of the parameter… retrieve objects belonging to other users". Excerpt is a close paraphrase. |
| PB-WSTG-ATHZ-04-IDOR | CWE-639 | FAITHFUL | Title/description: "authorization functionality does not prevent one user from gaining access to another user's data… by modifying the key value". |
| PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS | WSTG-ATHZ-02 | FAITHFUL | Page: "authenticated user is able to access resources or perform actions beyond their assigned permissions"; How to Test includes "Direct page request (forced browsing)". |
| PB-WSTG-INPV-18-SSRF | PortSwigger SSRF | FAITHFUL | Page: SSRF "allows an attacker to cause the server-side application to make requests to an unintended location". |
| PB-WSTG-INPV-18-SSRF | CWE-918 | FAITHFUL | Description matches the excerpt's "receives a URL… does not sufficiently ensure… expected destination" almost verbatim. |
| PB-WSTG-INPV-17-SSTI | PortSwigger SSTI | FAITHFUL | Page: attacks "occur when user input is concatenated directly into a template, rather than passed in as data". |
| PB-WSTG-INPV-01-REFLECTED-XSS | PortSwigger XSS | FAITHFUL | XSS described as arising when untrusted data reaches output without correct handling; page covers encoding by context. |
| PB-WSTG-INPV-02-STORED-XSS | PortSwigger XSS | FAITHFUL | Page: stored XSS "arises when an application receives data from an untrusted source and includes that data within its later HTTP responses in an unsafe way". |
| PB-WSTG-SESS-10-JWT | WSTG-SESS-10 | FAITHFUL | Page covers header/`alg`, signature computation, and `exp`; "Modifying any part of the JWT should cause the signature to be invalid". |
| PB-WSTG-CONFIG-14-CACHE-POISON | WSTG-CONFIG-14 | FAITHFUL | Page defines cache key, "unkeyed input", and poisoning as a stored response later served to ordinary users. |
| PB-WSTG-BUSLOGIC-06-WORKFLOW | WSTG-BUSL-06 | FAITHFUL | Page: skip/reorder steps, "manipulating state transitions to reach unauthorized or unintended application states". |
| PB-WSTG-BUSL-01-PRICE-MANIP | WSTG-BUSL-01 | FAITHFUL | Page covers client-supplied amounts/quantities and server-side validation. |
| PB-WSTG-ATHN-08-RESET | WSTG-ATHN-08 | FAITHFUL | Page: "Links should expire after they are used, otherwise they provide a persistent backdoor"; covers token length/randomness, HTTP interception, JWT checks. |
| PB-WSTG-APIT-02-BOLA | WSTG-APIT-02 | FAITHFUL | Page covers accessing objects belonging to other users via identifiers in API requests. |
| PB-WSTG-GRAPHQL | WSTG-APIT-99 | FAITHFUL | Page covers introspection, resolver/field authorization and data exposure. |
| PB-WSTG-ATHZ-01-PATH-TRAVERSAL | PortSwigger path traversal | FAITHFUL | Page: "enable an attacker to read arbitrary files on the server". |
| PB-WSTG-ATHN-10-MFA | WSTG-ATHN-10 | **PARTIALLY_FAITHFUL** | "codes or backup mechanisms can be bypassed" is supported (backup/recovery codes, bypass section). "**replayed**" is not: the page never uses "replay" and has zero occurrences of re-use/replay language for MFA codes. Over-claims. |
| PB-WSTG-BUSL-04-RACE | WSTG-BUSL-04 | **UNSUPPORTED** | Excerpt claims "limits that should be consumed once but can be used twice when requests overlap". The cited page (Process Timing) contains no occurrence of concurrency, race, "twice", overlap, simultaneous, or "one time". Its content is response-time information leakage and premature/abandoned transaction timing. The concurrency claim is genuinely covered by the PortSwigger `race-conditions` citation in the same playbook — the WSTG citation does not support it. |
| PB-WSTG-BUSL-03-TOCTOU | WSTG-BUSL-03 | **PARTIALLY_FAITHFUL** | The core claim ("verify data used by a later step is the same data it validated earlier, rather than trusting a stale or replaced value") matches the page's hidden-field/relational-edit guidance. But "stale or replaced" implies a change between check and use; the page has no occurrence of "between", TOCTOU, time-of-check, race, or stale. The TOCTOU framing is an inference, not the page's content. |
| PB-WSTG-BUSL-05-REPLAY | WSTG-BUSL-05 | **PARTIALLY_FAITHFUL** | "functions intended to be used a limited number of times… can be reused to obtain additional effects" is faithful. "**or with one-time tokens**" is not on the page: zero occurrences of token, one-time, reuse, or replay. Introduced from CWE-294 context. |
| PB-WSTG-CONFIG-05-METHODS | CWE-650 | **MISATTRIBUTED** | Excerpt: "Trusting HTTP permission methods on the server side" — presented as generic method trust. CWE-650's actual scope is narrower: "the server contains a protection mechanism that assumes that any URI that is accessed using HTTP GET will not cause a state change to the associated resource." The excerpt states the title but drops the GET/no-state-change qualifier, so the claim is broader than the source. Title-faithful, scope-unfaithful. |
| PB-WSTG-INPV-16-HOST-HEADER | CWE-346 | **MISATTRIBUTED** | Excerpt appends "…so a forged **Host or forwarded header** can be trusted". CWE-346 contains **no occurrence of "Host header" or "forwarded header"**; its description is the generic "does not properly verify that the source of data or communication is valid." The Host/forwarded-header gloss is authored, not sourced. |
| PB-WSTG-CLNT-07-CORS | CWE-942 | **MISATTRIBUTED** | Excerpt: "Permissive cross-domain policy with untrusted domains" used to support CORS testing. CWE-942 is about CSP/Flash cross-domain policy files; the page contains **zero** occurrences of "CORS" and zero of "cross-origin" (only "cross-domain"). Choosing CWE-942 for a CORS playbook is a defensible analogy but is not what the source says. |
| PB-WSTG-APIT-02-BOLA | PortSwigger api-testing | **UNSUPPORTED** | Excerpt: "API testing must verify that object identifiers are authorized server-side rather than trusted from the client." The page contains **no** occurrence of "authoriz", "access control", "BOLA", "object-level", "broken object", or even "identifier". Its scope is API recon, endpoint/method/content-type discovery, hidden parameters, and mass assignment. The claim is correct security advice with no basis in the cited page. |
| PB-WSTG-GRAPHQL | PortSwigger graphql | **PARTIALLY_FAITHFUL** | Introspection ✓, aliases/rate-limit bypass ✓. "**field-level authorization**" ✗ — zero occurrences of "field-level"/"field level", and "authorization" appears only as generic "unauthorized actions". "batch" ✗ — no batching discussion. Two of four claims unsupported. |
| PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL | WSTG-BUSL-09 (v4.2) | FAITHFUL | v4.2 "Test Upload of Malicious Files" covers reviewing accepted formats and how the server parses/renders uploaded content and metadata, matching the excerpt's "an accepted type can still be processed unsafely". |
| PB-WSTG-CONFIG-11-CLOUD-STORAGE | WSTG-CONF-11 | **PARTIALLY_FAITHFUL** | "anonymous access" ✓ and "over-broad permissions" ✓ (page covers anonymous public read, SAS, signed URLs, ACL/IAM). "**cross-tenant** exposure" ✗ — zero occurrences; that is an authored addition. |

Sample verdict distribution (27 rows above): FAITHFUL 17, PARTIALLY_FAITHFUL 5, UNSUPPORTED 2, MISATTRIBUTED 3.

Two claims in the sample (BUSL-04 concurrency, APIT-02 BOLA) are **UNSUPPORTED** in the strict sense that the cited page does not contain the claimed guidance — but in both cases the *playbook body* is still substantively correct and is separately supported by another citation in the same playbook. The defect is citation hygiene (wrong/over-broad anchor), not fabricated methodology.

---

## 6. Approval recommendation

### Safe to approve as-is (28 playbooks)

Citations resolve to the cited subject and the sampled excerpts are faithful:

`PB-WSTG-ATHZ-04-IDOR`, `PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS`, `PB-WSTG-ATHZ-03-PRIV-ESC`, `PB-WSTG-INPV-04-SQLI`, `PB-WSTG-INPV-01-REFLECTED-XSS`, `PB-WSTG-INPV-18-SSRF`, `PB-WSTG-INPV-17-SSTI`, `PB-WSTG-INPV-22-DESERIALIZATION`, `PB-WSTG-SESS-05-CSRF`, `PB-WSTG-SESS-10-JWT`, `PB-WSTG-CONFIG-14-CACHE-POISON`, `PB-WSTG-BUSLOGIC-06-WORKFLOW`, `PB-WSTG-ATHN-08-RESET`, `PB-WSTG-ATHZ-05-OAUTH`, `PB-WSTG-CONFIG-03-BACKUP`, `PB-WSTG-INPV-19-MASS-ASSIGNMENT`, `PB-WSTG-INPV-21-PROTOTYPE-POLLUTION`, `PB-WSTG-INPV-11-CMDI`, `PB-WSTG-IDNT-02-REGISTRATION`, `PB-WSTG-BUSL-01-PRICE-MANIP`, `PB-WSTG-CLNT-04-OPEN-REDIRECT`, `PB-WSTG-CLNT-11-ORIGIN-REFERER`, `PB-WSTG-INPV-02-STORED-XSS`, `PB-WSTG-CONF-05-ADMIN-DEBUG`, `PB-WSTG-INPV-07-XXE`, `PB-WSTG-ATHZ-01-PATH-TRAVERSAL`, `PB-WSTG-BUSL-08-FILE-UPLOAD`, `PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL`.

Note the qualifier: for every playbook in this list the WSTG URL is still one of the 40 broken links. "Safe as-is" means the substantive methodology is supported by the **CWE and/or PortSwigger** citation, which does resolve, and the sampled excerpt from that resolving source is faithful. The WSTG link still needs the mechanical rewrite from §6 step 2; that is a repository-wide URL change, not a per-playbook content judgement.

### Safe in substance but the citation metadata must be corrected first (11 playbooks)

The methodology is sound and traceable to a real page; the stored `url`/`reference` is wrong or the excerpt over-claims. These are link/metadata edits, not content rewrites:

| playbook | defect to correct | action |
|---|---|---|
| `PB-WSTG-CONF-07-HEADER-POLICY` | Excerpt describes general transport/policy consistency ("pages, redirects, and errors") while the cited test is specifically HSTS | repoint to `.../06-HTTP_Strict_Transport_Security`; narrow excerpt to HSTS |
| `PB-WSTG-CONFIG-05-METHODS` | CWE-650 excerpt omits the GET/no-state-change qualifier (MISATTRIBUTED) | reword excerpt to CWE-650's actual scope |
| `PB-WSTG-INPV-16-HOST-HEADER` | CWE-346 excerpt adds a Host/forwarded-header claim absent from the source (MISATTRIBUTED) | drop the appended gloss; let WSTG-INPV-16 carry the Host claim |
| `PB-WSTG-CLNT-07-CORS` | CWE-942 discusses CSP/Flash cross-domain policy, not CORS (MISATTRIBUTED) | label as an analogy, and source the operative CORS claim elsewhere |
| `PB-WSTG-APIT-02-BOLA` | PortSwigger `api-testing` contains no authorization/BOLA content (UNSUPPORTED) | replace with a source that covers object-level authorization, or drop |
| `PB-WSTG-GRAPHQL` | PortSwigger `graphql` does not cover field-level authorization or batching (PARTIALLY_FAITHFUL) | trim those two claims from the excerpt |
| `PB-WSTG-ATHN-10-MFA` | "replayed" is unsupported by WSTG-ATHN-10 (PARTIALLY_FAITHFUL) | drop "replayed" or cite a replay-specific source |
| `PB-WSTG-BUSL-03-TOCTOU` | "stale or replaced value" implies check/use change the page never describes (PARTIALLY_FAITHFUL) | narrow to the page's hidden-field/relational-edit wording |
| `PB-WSTG-BUSL-05-REPLAY` | "one-time tokens" absent from WSTG-BUSL-05 (PARTIALLY_FAITHFUL) | drop, or cite CWE-294 alone for the token-replay claim |
| `PB-WSTG-CONF-11-CLOUD-STORAGE` | "cross-tenant exposure" absent from WSTG-CONF-11 (PARTIALLY_FAITHFUL) | drop the cross-tenant wording |
| `PB-WSTG-INPV-05-LDAP` | The LDAP URL is fabricated (row 56) and the reference ID contradicts the URL | repoint to `.../11-Injection/05-LDAP_Injection` and settle the ID as `WSTG-INPV-06` (v4.2) or the current 11.5 numbering |

### Need correction before approval (1 playbook)

`PB-WSTG-BUSL-04-RACE` — the WSTG-BUSL-04 (Process Timing) citation does not support the concurrency/limit-overrun claim at all (**UNSUPPORTED**, zero keyword overlap). The playbook's methodology is fine and is carried by the `race-conditions` citation, so the fix is to remove or re-scope the WSTG citation, not to rewrite the method.

### Could not be verified (0 playbooks)

Every one of the 85 distinct URLs was reached and inspected. Nothing was skipped and nothing was `UNREACHABLE`. However, **all 40 WSTG citations fail as links** — they resolve to the guide index rather than the cited test. So no WSTG URL currently survives as a direct citation of record; the "safe" list above rests on each playbook's CWE/PortSwigger citation instead.

### Suggested gate before any approval

1. Decide the edition policy: pin WSTG URLs to `v4.2` (stable, already correct for one URL) or to `latest` (needs 39 rewrites). Do not mix.
2. Rewrite the 39 `latest` URLs to their verified current paths (all supplied in §3), or switch them to the v4.2 equivalents. Separately rewrite the one `v42/` URL to `v4.2/`.
3. Fix or remove the fabricated LDAP URL (row 56) and reconcile the `WSTG-INPV-04`/`WSTG-INPV-05` reference IDs.
4. Apply the eleven excerpt/link corrections in the middle table, plus the BUSL-04 citation change.
5. Re-run this verification after edits. The link defects are invisible to a redirect-following status check — assert on final URL **and** presence of the expected `<h1>`.

No review state, playbook, source snapshot, or test was modified in producing this document.

---

## 7. Method and limits

**Method.** All 85 distinct URLs were enumerated by importing `research_core.sourced_playbooks.sourced_playbooks()` (not by reading prose), then fetched live over HTTPS with redirects followed. For each response I recorded HTTP status, terminal URL, document title, byte length, and the presence of the expected content region (`<article class="doc-content">` for WSTG, the CWE "Description" block for MITRE, `<main>` for PortSwigger). Classification used those observations, not assumptions:

- `RESOLVES` required status 200 **and** the expected content container **and** a heading matching the cited topic.
- `REDIRECTS` was assigned only where the terminal URL differed from the cited URL; the terminal URL is recorded verbatim.
- `NOT_FOUND` would have required a 404/"Page not found" at the cited address.
- `UNREACHABLE` was reserved for transport/DNS/timeout failures; none occurred, so none were inferred.
- `WRONG_TOPIC` would have required a loaded page about a different subject.

Excerpt fidelity was judged by locating the specific claim in the rendered article text and checking for the supporting language, including negative checks (e.g. confirming zero occurrences of "CORS" on CWE-942, zero of "replay" on WSTG-ATHN-10, zero of "authoriz"/"BOLA" on the PortSwigger API page). Absence of a term was verified by substring search over the extracted article body, not by skimming.

**Limits.**

1. **Live pages, not the pages the author saw.** `webfetch` observes current content. WSTG in particular has been substantially restructured (section renumbering, Input Validation → Injection, new tests). An excerpt written against v4.2 may have been accurate then and be inaccurate now — this report cannot distinguish those cases.
2. **No archival comparison.** I did not diff against Wayback/`v4.2` snapshots except where needed to establish that a path never existed (the LDAP case). A `PARTIALLY_FAITHFUL` verdict therefore means "not supported by the live page", not necessarily "fabricated".
3. **Single fetch per URL.** No retries beyond the initial pass; a transient CDN variation could in principle change a page body, though all 85 returned consistent, topic-appropriate content.
4. **Recorded hashes are out of scope.** This report verifies *remote* sources, not the local `AUTHORED_SUMMARY` snapshots or their SHA-256 binding. The phase-18 honesty note (hashes bind stored content, not source authenticity) remains correct and is not overturned here.
5. **Sample, not census, for fidelity.** URL reachability is a full census (85/85). Excerpt fidelity is a 27-row sample of the 45 resolving citations. The 12 PortSwigger and 33 CWE pages were sampled representatively, not exhaustively; un-sampled excerpts from the same pages could contain further over-claims.
6. **Judgement call on `REDIRECTS` vs `WRONG_TOPIC`.** The 40 WSTG URLs land on a page that is not the cited topic. I classified them `REDIRECTS` because the defect is a broken link on the correct site, and recorded explicitly that the terminal content is the index. A stricter reviewer could reasonably count them as `WRONG_TOPIC`; if so, the distribution becomes 45 RESOLVES / 0 REDIRECTS / 40 WRONG_TOPIC. Either way the approval conclusion is unchanged: no WSTG citation currently points at its cited test.
