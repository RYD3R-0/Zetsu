"""Vocabulary alignment for the technique capability gate.

Measured defect this file locks down: eight sourced Playbooks declared a
capability that ``research_core.hunting.TECHNIQUE_CAPABILITIES`` did not list,
so ``research_core.technique_hypotheses.technique_candidates`` could never emit
a ``READY_FOR_TESTING`` candidate for them (the gate forces ``capability_gap``).

Three of those eight were a *vocabulary* mismatch, not a capability gap:

* ``PB-WSTG-ATHN-10-MFA`` declares ``controlled_mfa``;
* ``PB-WSTG-ATHN-08-RESET`` declares ``controlled_mailbox``;
* ``PB-WSTG-ATHZ-05-OAUTH`` declares ``oauth_client_fixture``.

Reading the fixtures shows the first two mechanisms really exist locally while
OAuth does not exist at all:

* MFA is enforced by ``research_core.auth_mock.SyntheticAuthDomain.login``
  (``auth_mock.py`` lines 423-495): no code yields ``MFA_REQUIRED`` with no
  session, a wrong code yields ``INVALID_MFA``, a correct code yields
  ``auth_level="MFA"``. The codes are researcher-known seeds in
  ``auth_mock.SYNTHETIC_ACCOUNTS`` (``mfa_enabled`` / ``mfa_code``).
* Reset tokens are ``SyntheticAuthDomain.request_password_reset`` /
  ``validate_reset_token`` / ``reset_password`` (``auth_mock.py`` 681-849):
  account-bound, expiring, ``single_use`` rows in ``synthetic_reset_tokens``,
  with session invalidation on use.
* The controlled mailbox is ``research_core.mailbox.SyntheticMailbox``:
  ``issue_verification`` accepts ``kind="PASSWORD_RESET"`` (``mailbox.py`` 209)
  and ``retrieve_secret`` / ``consume_verification`` audit, expire, and
  single-consume the secret.
* OAuth has no implementation. There is no authorization server, client
  registry, ``redirect_uri`` validator, ``state``/PKCE handling, or code
  redemption path in ``src/``. The only AUTH-06 artifact is the fixed marker
  fixture ``research_core.class_mock.CLASS_FIXTURES["oauth_flaw"]``
  (``class_mock.py`` 357-366), which reports a pre-configured observation.

So the honest change is vocabulary only: add the two names the fixtures actually
provide, and leave ``oauth_client_fixture`` blocked. The gate in
``technique_hypotheses.py`` is not modified and is still proven to block the
genuine gaps.

Every assertion below cites the code that backs it. No network, clock, or live
target is involved.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.auth_mock import SYNTHETIC_ACCOUNTS, SyntheticAuthDomain
from research_core.class_mock import CLASS_FIXTURES
from research_core.class_readiness import ClassReadinessRegistry
from research_core.domain import ScopeRule
from research_core.execution import ExecutionEngine
from research_core.factory import build_mock_system
from research_core.hunting import TECHNIQUE_CAPABILITIES
from research_core.mailbox import SyntheticMailbox
from research_core.sourced_playbooks import sourced_playbooks
from research_core.stateful_mock import StatefulMockDomain
from research_core.store import Store
from research_core.technique_discovery import (
    discover_techniques,
    observe_feature,
)
from research_core.technique_hypotheses import technique_candidates

# Every capability the runtime declares must be traceable to real code. The map
# is deliberately explicit rather than inferred: a capability added to
# ``TECHNIQUE_CAPABILITIES`` without an entry here fails the backing test.
#
# Each entry names the providing class plus the concrete attributes that make
# the capability true. Structural probes are used for the long-standing entries;
# the two names this change adds are additionally proven behaviourally in
# ``test_mfa_and_reset_mechanisms_are_behaviourally_real`` below.
CAPABILITY_PROVIDERS: dict[str, tuple[str, type, tuple[str, ...]]] = {
    # Deterministic, networkless dispatch only:
    # research_core/execution.py line 548 ``ExecutionEngine`` and line 163
    # ``MockRuntime`` (whose docstring states it has no network implementation).
    "read_only_execution": (
        "research_core.execution.ExecutionEngine",
        ExecutionEngine,
        ("execute",),
    ),
    # Distinct accounts and tenants are seeded and enumerated by
    # research_core/auth_mock.py lines 19-52 ``SYNTHETIC_ACCOUNTS`` and line 907
    # ``authorization_matrix``.
    "two_account_contexts": (
        "research_core.auth_mock.SyntheticAuthDomain",
        SyntheticAuthDomain,
        ("authorization_matrix", "list_accounts", "seed_engagement"),
    ),
    # Workflow transitions live in research_core/stateful_mock.py line 489
    # ``apply_workflow`` and are dispatched by
    # research_core/execution.py line 301 ``MockBusinessLogicRuntime``.
    "workflow_fixture": (
        "research_core.stateful_mock.StatefulMockDomain",
        StatefulMockDomain,
        ("apply_workflow",),
    ),
    # File lifecycle lives in research_core/stateful_mock.py lines 1092/1290/1517
    # and is dispatched by research_core/execution.py line 394
    # ``MockFileHandlingRuntime``.
    "file_fixture": (
        "research_core.stateful_mock.StatefulMockDomain",
        StatefulMockDomain,
        ("upload_file", "process_file", "retrieve_file"),
    ),
    # Pre-auth creation, resolution, rotation, logout, expiry, and revocation:
    # research_core/auth_mock.py lines 334/346/580/608/627.
    "session_lifecycle_fixture": (
        "research_core.auth_mock.SyntheticAuthDomain",
        SyntheticAuthDomain,
        (
            "create_pre_auth_session",
            "login",
            "resolve_session",
            "logout",
            "rotate_session",
        ),
    ),
    # Account-bound single-use tokens: reset tokens at
    # research_core/auth_mock.py lines 681/748/779 and download tokens at
    # research_core/stateful_mock.py lines 1445/1493.
    "account_token_fixture": (
        "research_core.auth_mock.SyntheticAuthDomain",
        SyntheticAuthDomain,
        ("request_password_reset", "validate_reset_token", "reset_password"),
    ),
    # The factor challenge itself: research_core/auth_mock.py line 346 ``login``
    # accepts ``mfa_code`` and enforces it at lines 423-495; the factor seeds are
    # ``SYNTHETIC_ACCOUNTS[...]["mfa_enabled"] / ["mfa_code"]``. Scope is
    # honestly limited to the challenge + session level, not OTP replay or
    # rate limiting.
    "controlled_mfa": (
        "research_core.auth_mock.SyntheticAuthDomain",
        SyntheticAuthDomain,
        ("login",),
    ),
    # research_core/mailbox.py line 186 ``SyntheticMailbox``: ``issue_verification``
    # accepts kind="PASSWORD_RESET" (line 209), and ``retrieve_secret`` (363) /
    # ``consume_verification`` (435) audit, expire, and single-consume.
    "controlled_mailbox": (
        "research_core.mailbox.SyntheticMailbox",
        SyntheticMailbox,
        ("issue_verification", "retrieve_secret", "consume_verification"),
    ),
}

# Playbooks that still require a capability the runtime genuinely lacks. The
# reason is part of the record so a later reader cannot mistake it for a stale
# allowlist entry. OAuth is the only one this change deliberately left blocked;
# the other five were already gaps and must stay gaps.
KNOWN_CAPABILITY_GAPS: dict[str, dict[str, object]] = {
    "PB-WSTG-ATHZ-05-OAUTH": {
        "capabilities": frozenset({"oauth_client_fixture"}),
        "reason": (
            "No OAuth/OIDC authorization-server or registered-client model "
            "exists. There is no redirect_uri validator, state/PKCE handling, or "
            "authorization-code redemption path in src/; the only AUTH-06 "
            "artifact is the fixed marker fixture "
            "research_core.class_mock.CLASS_FIXTURES['oauth_flaw'] "
            "(class_mock.py 357-366), which reports a pre-configured observation "
            "and models no flow. The playbook's methodology cannot be exercised, "
            "so the requirement must remain."
        ),
    },
    "PB-WSTG-INPV-01-REFLECTED-XSS": {
        "capabilities": frozenset({"browser_context"}),
        "reason": (
            "Confirming reflected script execution needs a browser engine. "
            "research_core/execution.py line 503 ``MockBrowserRuntime`` is a "
            "deterministic stub that returns fixed DOM text and never executes "
            "script."
        ),
    },
    "PB-WSTG-INPV-21-PROTOTYPE-POLLUTION": {
        "capabilities": frozenset({"browser_context"}),
        "reason": (
            "A prototype-pollution client-side sink needs a live DOM. "
            "``MockBrowserRuntime`` (execution.py line 503) does not model one."
        ),
    },
    "PB-WSTG-CLNT-07-CORS": {
        "capabilities": frozenset({"browser_context"}),
        "reason": (
            "A credentialed cross-origin read must be demonstrated by a browser "
            "enforcing CORS. No browser engine exists; ``MockBrowserRuntime`` is "
            "a stub and no CORS evaluator is modelled."
        ),
    },
    "PB-WSTG-INPV-18-SSRF": {
        "capabilities": frozenset({"oob_listener"}),
        "reason": (
            "Blind SSRF confirmation needs an out-of-band callback receiver. No "
            "listener or callback sink exists anywhere in src/."
        ),
    },
    "PB-WSTG-CONFIG-14-CACHE-POISON": {
        "capabilities": frozenset({"cache_probe"}),
        "reason": (
            "Cache poisoning needs a shared-cache keying model. No cache is "
            "modelled; ``research_core.class_mock.CLASS_FIXTURES['cache_poisoning']`` "
            "is a fixed marker that returns a configured observation."
        ),
    },
}

# The five pre-existing gaps (browser, OOB, cache). These must remain blocked so
# this change cannot be mistaken for a general weakening of the gate.
GENUINE_GAP_PLAYBOOK_IDS: tuple[str, ...] = (
    "PB-WSTG-INPV-01-REFLECTED-XSS",
    "PB-WSTG-INPV-18-SSRF",
    "PB-WSTG-CLNT-07-CORS",
    "PB-WSTG-CONFIG-14-CACHE-POISON",
    "PB-WSTG-INPV-21-PROTOTYPE-POLLUTION",
)

# The endpoint used by the behavioural test. It is the same path
# ``research_core.rest_graphql_mock.MockAuthenticationRuntime`` maps to
# ``mfa_bypass`` (rest_graphql_mock.py line 784).
MFA_PATH = "/auth/mfa"


def _playbooks() -> dict[str, object]:
    return {entry.playbook_id: entry for entry in sourced_playbooks()}


def _undeclared(entry, declared: set[str]) -> set[str]:
    return {str(capability) for capability in entry.capabilities} - declared


class CapabilityVocabularyTests(unittest.TestCase):
    def test_technique_capabilities_are_all_backed_by_code(self) -> None:
        """Every declared capability names the class that provides it.

        A capability with no provider is a claim with no runtime, which is
        exactly the defect this change fixes in the other direction. The keys
        must match ``TECHNIQUE_CAPABILITIES`` exactly, so neither a new
        undeclared capability nor a deleted provider can pass silently.
        """
        declared = set(TECHNIQUE_CAPABILITIES)
        self.assertEqual(
            len(declared),
            len(TECHNIQUE_CAPABILITIES),
            "the declared capability list must not contain duplicates",
        )
        self.assertEqual(
            set(CAPABILITY_PROVIDERS),
            declared,
            "every declared capability needs an explicit provider entry",
        )

        for capability in TECHNIQUE_CAPABILITIES:
            with self.subTest(capability=capability):
                provider_name, provider_class, attributes = CAPABILITY_PROVIDERS[
                    capability
                ]
                self.assertTrue(provider_name.strip())
                for attribute in attributes:
                    self.assertTrue(
                        hasattr(provider_class, attribute),
                        f"{capability}: {provider_name} lacks {attribute}",
                    )
                    member = getattr(provider_class, attribute)
                    self.assertTrue(
                        callable(member),
                        f"{capability}: {provider_name}.{attribute} is not callable",
                    )

    def test_mfa_and_reset_playbooks_are_no_longer_blocked(self) -> None:
        """The two corrected Playbooks declare only provided capabilities.

        PB-WSTG-ATHN-10-MFA declares ``controlled_mfa`` (now provided by
        ``SyntheticAuthDomain.login``). PB-WSTG-ATHN-08-RESET declares
        ``controlled_mailbox`` (now provided by ``SyntheticMailbox``). Neither
        may retain a name outside ``TECHNIQUE_CAPABILITIES``.
        """
        declared = set(TECHNIQUE_CAPABILITIES)
        entries = _playbooks()

        mfa = entries["PB-WSTG-ATHN-10-MFA"]
        self.assertIn("controlled_mfa", mfa.capabilities)
        self.assertEqual(_undeclared(mfa, declared), set())

        reset = entries["PB-WSTG-ATHN-08-RESET"]
        self.assertIn("controlled_mailbox", reset.capabilities)
        self.assertEqual(_undeclared(reset, declared), set())

    def test_oauth_gap_is_recorded_honestly(self) -> None:
        """OAuth stays blocked because no OAuth mechanism exists.

        ``oauth_client_fixture`` is not in ``TECHNIQUE_CAPABILITIES``, so the
        Playbook must still declare a capability outside the set, and that gap
        must be recorded explicitly with a reason that names the absent
        mechanism rather than hiding behind an allowlist.
        """
        declared = set(TECHNIQUE_CAPABILITIES)
        entry = _playbooks()["PB-WSTG-ATHZ-05-OAUTH"]

        self.assertNotIn("oauth_client_fixture", declared)
        self.assertIn("oauth_client_fixture", entry.capabilities)
        self.assertEqual(
            _undeclared(entry, declared), {"oauth_client_fixture"}
        )

        record = KNOWN_CAPABILITY_GAPS["PB-WSTG-ATHZ-05-OAUTH"]
        self.assertEqual(record["capabilities"], frozenset({"oauth_client_fixture"}))
        reason = str(record["reason"])
        self.assertIn("OAuth", reason)
        self.assertIn("oauth_flaw", reason)

        # The only AUTH-06 artifact is a fixed marker fixture. It must not be
        # upgraded into a claimed flow model by this change.
        fixture = CLASS_FIXTURES["oauth_flaw"]
        self.assertEqual(fixture.subclass_id, "AUTH-06")
        self.assertTrue(fixture.payload)
        # A fixed marker has no request/response modelling of a redirect_uri,
        # an authorization code, or a client registration.
        self.assertFalse(hasattr(fixture, "redirect_uri"))
        self.assertFalse(hasattr(fixture, "authorization_code"))
        self.assertFalse(hasattr(fixture, "client_id"))

    def test_genuine_gaps_remain_blocked(self) -> None:
        """The browser/OOB/cache gaps are untouched by this vocabulary fix.

        Proving the gate still reports these five as undeclared shows the
        change added two real capabilities rather than lowering the bar.
        """
        declared = set(TECHNIQUE_CAPABILITIES)
        entries = _playbooks()

        for playbook_id in GENUINE_GAP_PLAYBOOK_IDS:
            with self.subTest(playbook_id=playbook_id):
                entry = entries[playbook_id]
                missing = _undeclared(entry, declared)
                self.assertTrue(
                    missing,
                    f"{playbook_id} unexpectedly became unblocked",
                )
                expected = set(KNOWN_CAPABILITY_GAPS[playbook_id]["capabilities"])
                self.assertEqual(missing, expected)

        # Both names this change added must be absent from these blocks.
        blocked_names: set[str] = set()
        for playbook_id in GENUINE_GAP_PLAYBOOK_IDS:
            blocked_names.update(_undeclared(entries[playbook_id], declared))
        self.assertEqual(
            blocked_names, {"browser_context", "oob_listener", "cache_probe"}
        )

    def test_no_playbook_declares_an_unknown_capability_silently(self) -> None:
        """Every declared name is either provided or an explicit known gap.

        This is the guard against future drift in either direction: a new
        invented capability name fails, and so does a capability whose provider
        was removed while the Playbook kept the requirement.
        """
        declared = set(TECHNIQUE_CAPABILITIES)
        known_gap_names: set[str] = set()
        for record in KNOWN_CAPABILITY_GAPS.values():
            known_gap_names.update(str(item) for item in record["capabilities"])

        unknown: dict[str, set[str]] = {}
        observed_gap_playbooks: set[str] = set()
        for entry in sourced_playbooks():
            names = {str(capability) for capability in entry.capabilities}
            self.assertTrue(names, f"{entry.playbook_id} declares no capability")
            missing = names - declared
            if missing:
                observed_gap_playbooks.add(entry.playbook_id)
            unknown_names = missing - known_gap_names
            if unknown_names:
                unknown[entry.playbook_id] = unknown_names

        self.assertEqual(
            unknown,
            {},
            "a playbook declares a capability that is neither provided nor a "
            "documented gap",
        )
        self.assertEqual(
            observed_gap_playbooks,
            set(KNOWN_CAPABILITY_GAPS),
            "documented capability gaps must be real, current, and exhaustive",
        )

    def test_mfa_playbook_can_now_produce_a_candidate(self) -> None:
        """Behavioural proof: the MFA technique is no longer a capability gap.

        Approve PB-WSTG-ATHN-10-MFA, build its cards, then run discovery and
        ``technique_candidates`` for a feature observed at ``/auth/mfa``
        (the path ``MockAuthenticationRuntime`` maps to ``mfa_bypass``,
        rest_graphql_mock.py line 784). The candidate may still be
        NEEDS_CONTEXT for an unrelated reason; what must not happen is
        ``evidence_basis == "capability_gap"``.

        The differential below runs the identical pipeline once with
        ``controlled_mfa`` withheld, proving the outcome change is caused by the
        vocabulary addition and not by an unrelated edit.
        """
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "capability-vocabulary",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test",
                        source_reference="capability vocabulary fixture",
                    )
                ],
            )
            store.activate_engagement(
                engagement.engagement_id,
                f"ACTIVATE {engagement.engagement_id}",
            )
            system = build_mock_system(store, root)

            playbooks = system["playbooks"]
            playbooks.import_sourced_playbooks()
            for status, role in (
                ("PROPOSED", "AUTHOR"),
                ("REVIEWED", "REVIEWER"),
                ("APPROVED", "APPROVER"),
            ):
                playbooks.transition(
                    "PB-WSTG-ATHN-10-MFA",
                    1,
                    status,
                    actor=f"capability-vocabulary-{role.lower()}",
                    role=role,
                    rationale="Capability vocabulary regression check.",
                )
            approved = playbooks.get_version("PB-WSTG-ATHN-10-MFA", 1)
            self.assertIsNotNone(approved)
            assert approved is not None
            self.assertEqual(approved["status"], "APPROVED")
            self.assertIs(approved["integrity_ok"], True)

            cards = system["hypothesis"].technique_knowledge.cards()
            mfa_cards = [
                card
                for card in cards
                if card.playbook_id == "PB-WSTG-ATHN-10-MFA"
            ]
            self.assertTrue(mfa_cards)
            for card in mfa_cards:
                # The card still honestly declares the factor requirement; only
                # the runtime's ability to provide it changed.
                self.assertIn("controlled_mfa", card.required_capabilities)

            endpoints = [
                {
                    "path_template": MFA_PATH,
                    "methods": ["POST"],
                    "function_class": "AUTHENTICATION",
                }
            ]
            observed = observe_feature(
                feature_name="MFA challenge",
                endpoint_facts=endpoints,
                application_technology="http",
            )
            readiness = ClassReadinessRegistry(store)

            def candidate_for(capabilities):
                discovery = discover_techniques(
                    observed=observed,
                    cards=cards,
                    capabilities=capabilities,
                    max_candidates=100,
                )
                found = technique_candidates(
                    feature_name="MFA challenge",
                    observed=observed,
                    discovery=discovery,
                    class_readiness=readiness,
                    max_candidates=100,
                    endpoint_facts=endpoints,
                )
                return next(
                    candidate
                    for candidate in found
                    if candidate.class_id == "AUTH-04"
                )

            # Control: without the new name the same card is a capability gap.
            withheld = tuple(
                capability
                for capability in TECHNIQUE_CAPABILITIES
                if capability != "controlled_mfa"
            )
            self.assertNotIn("controlled_mfa", withheld)
            before = candidate_for(withheld)
            self.assertEqual(before.evidence_basis, "capability_gap")
            self.assertIn("controlled_mfa", before.claim)

            # Actual product vocabulary: the gate must no longer fire.
            after = candidate_for(TECHNIQUE_CAPABILITIES)
            self.assertNotEqual(
                after.evidence_basis,
                "capability_gap",
                "adding the capability must clear the capability-gap gate",
            )
            self.assertNotIn("runtime lacks required capabilities", after.claim)
            # The scope builder for ("AUTH", "AUTH-04") is
            # authentication_claim_scope(mechanism="mfa_bypass") at
            # technique_hypotheses.py line 121, so this endpoint is scoped and
            # the candidate is genuinely testable, not merely unblocked.
            self.assertEqual(after.evidence_basis, "precise_scope_builder")
            self.assertEqual(after.lifecycle, "READY_FOR_TESTING")
            self.assertIsNotNone(after.claim_scope)
            assert after.claim_scope is not None
            self.assertEqual(
                after.claim_scope["dimensions"]["auth_mechanism"], "mfa_bypass"
            )
            self.assertEqual(
                after.claim_scope["coverage"]["endpoints"],
                [{"path_template": MFA_PATH, "methods": ["POST"]}],
            )

    def test_mfa_and_reset_mechanisms_are_behaviourally_real(self) -> None:
        """The two newly declared capabilities are exercised, not just present.

        Structural presence alone would repeat the original mistake in reverse:
        a method can exist and prove nothing. These calls assert the actual
        security decisions the Playbooks describe.

        Citations:
        * MFA challenge / rejection / acceptance: ``SyntheticAuthDomain.login``
          (auth_mock.py 423-495), seeds in ``SYNTHETIC_ACCOUNTS``.
        * Reset token issuance, single use, and expiry: ``request_password_reset``
          / ``validate_reset_token`` / ``reset_password`` (auth_mock.py 681-849)
          over ``synthetic_reset_tokens``.
        * Mailbox password-reset capture and single consumption:
          ``SyntheticMailbox.issue_verification`` (kind="PASSWORD_RESET",
          mailbox.py 209) and ``consume_verification`` (mailbox.py 435).
        """
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "capability-behaviour",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test",
                        source_reference="capability behaviour fixture",
                    )
                ],
            )
            store.activate_engagement(
                engagement.engagement_id,
                f"ACTIVATE {engagement.engagement_id}",
            )
            system = build_mock_system(store, root)
            auth = SyntheticAuthDomain(store)
            auth.ensure_seeded(engagement.engagement_id)

            # --- MFA factor enforcement -------------------------------------
            fixture = SYNTHETIC_ACCOUNTS["account-mfa"]
            self.assertTrue(fixture["mfa_enabled"])
            self.assertTrue(str(fixture["mfa_code"]).strip())

            challenged = auth.login(
                engagement.engagement_id,
                label="account-mfa",
                credential=str(fixture["password"]),
                secure=True,
            )
            self.assertEqual(challenged["status"], 401)
            self.assertEqual(challenged["body"]["auth_stage"], "MFA_REQUIRED")
            self.assertIs(challenged["body"]["mfa_required"], True)
            self.assertIs(challenged["body"]["session_created"], False)

            rejected = auth.login(
                engagement.engagement_id,
                label="account-mfa",
                credential=str(fixture["password"]),
                mfa_code="000000",
                secure=True,
            )
            self.assertEqual(rejected["status"], 401)
            self.assertEqual(rejected["body"]["error_code"], "INVALID_MFA")
            self.assertIs(rejected["body"]["authenticated"], False)

            accepted = auth.login(
                engagement.engagement_id,
                label="account-mfa",
                credential=str(fixture["password"]),
                mfa_code=str(fixture["mfa_code"]),
                secure=True,
            )
            self.assertEqual(accepted["status"], 200)
            self.assertEqual(accepted["body"]["auth_stage"], "AUTHENTICATED")
            self.assertEqual(accepted["body"]["auth_level"], "MFA")
            self.assertIs(accepted["body"]["session_created"], True)

            # --- Reset token lifecycle --------------------------------------
            requested = auth.request_password_reset(
                engagement.engagement_id, label="account-a", secure=True
            )
            token = requested["token"]
            self.assertTrue(token)
            self.assertIs(requested["body"]["token_reuse_allowed"], False)
            self.assertEqual(
                requested["body"]["delivery"], "SYNTHETIC_MAILBOX"
            )
            # Provenance only: the raw token is not echoed in an ordinary body.
            self.assertNotIn("token", requested["body"])

            reset = auth.reset_password(
                engagement.engagement_id,
                label="account-a",
                token=str(token),
                new_password="Synthetic-Rotated!",
                secure=True,
            )
            self.assertEqual(reset["status"], 200)
            self.assertIs(reset["body"]["password_reset"], True)

            # Single use: the consumed token must not validate again.
            replay = auth.validate_reset_token(
                engagement.engagement_id,
                label="account-a",
                token=str(token),
                secure=True,
            )
            self.assertIs(replay["body"]["token_valid"], False)
            self.assertIs(replay["body"]["token_reused"], True)

            # --- Controlled mailbox: password-reset secret capture -----------
            identities = system["identities"]
            accounts = system["test_accounts"]
            mailbox = system["mailbox"]
            identity = identities.add_identity(
                principal_id="capability-vocabulary-researcher",
                platform="local",
                external_id="capability-vocabulary-1",
                display_name="Capability Vocabulary",
            )
            identities.add_alias(
                str(identity["identity_id"]),
                engagement.engagement_id,
                address="capability-vocabulary@example.test",
                purpose="verification",
            )
            account = accounts.create(
                engagement.engagement_id,
                label="capability-vocabulary-account",
                role="USER",
                tenant="tenant-a",
                permissions=[],
                email="capability-vocabulary@example.test",
                state="ACTIVE",
                registration_source="SYNTHETIC_MAILBOX",
            )
            message = mailbox.issue_verification(
                engagement.engagement_id,
                alias_address="capability-vocabulary@example.test",
                account_id=str(account["account_id"]),
                kind="PASSWORD_RESET",
                secret="reset_synthetic_secret",
            )
            self.assertEqual(message["message_type"], "PASSWORD_RESET")
            self.assertEqual(message["status"], "UNUSED")

            captured = mailbox.consume_verification(
                engagement.engagement_id,
                alias_address="capability-vocabulary@example.test",
                accessor="capability-vocabulary",
                purpose="reset-capture",
                kind="PASSWORD_RESET",
            )
            self.assertEqual(captured["kind"], "PASSWORD_RESET")
            self.assertIs(captured["consumed"], True)

            # A consumed mailbox secret must not be retrievable again.
            from research_core.mailbox import MailboxSecretUnavailable

            with self.assertRaises(MailboxSecretUnavailable):
                mailbox.consume_verification(
                    engagement.engagement_id,
                    alias_address="capability-vocabulary@example.test",
                    accessor="capability-vocabulary",
                    purpose="reset-replay",
                    kind="PASSWORD_RESET",
                )


if __name__ == "__main__":
    unittest.main()
