# Review package manifest

This manifest inventories every file included in this package. Copied files
are SHA-256 compared with their project originals; the comparisons passed.
Generated explanatory documents are explicitly distinguished from source.

## Capture metadata

- Project root: `/home/ryder/Desktop/Zetsu/Zetsu`
- Package root: `/home/ryder/Desktop/Zetsu/foundation-review`
- Package is a sibling directory outside the project root: **verified**
- Git branch: `main`
- Git commit: `bc3949c2ea65cc91b45204c00817628c85957bd3`
- Git status at capture: `## main...origin/main`
- Test command: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
- Test result: 18 tests passed; complete output: `tests/test-run-output.txt`
- Standalone schema/migration files: none; schema is `_SCHEMA` in `src/research_core/store.py`

## Included files

| Package path | Type | Original path/source | SHA-256 |
|---|---|---|---|
| `README.md` | Generated review-package document | Generated for this package; no original project file | `ff564e82cd6b54f2b0c1b3395c75a21393b88cd732ab901e50473b0234f77818` |
| `architecture/docs/architecture/architecture-traceability.md` | Copied byte-for-byte | `Zetsu/docs/architecture/architecture-traceability.md` | `8e6203484c302f8b37113baae57967648c891cb895243ddaec8e2ffa9edbe41a` |
| `architecture/docs/architecture/implementation-overview.md` | Copied byte-for-byte | `Zetsu/docs/architecture/implementation-overview.md` | `7e4920ce7c4a705f0fb9c22353faa437eb0fb905c2212113c92fb985c5f46b21` |
| `architecture/docs/architecture/open-design-decisions.md` | Copied byte-for-byte | `Zetsu/docs/architecture/open-design-decisions.md` | `8b4e3b38c7c81251603a25640475032e90a90f80032d294302fa38b9e8ae9e99` |
| `architecture/docs/architecture/v0.7_architecture.md` | Copied byte-for-byte | `Zetsu/docs/architecture/v0.7_architecture.md` | `666a03c63dadeec7ce2fcd57ad8d63d9d96d2e6cd5c4adf86304581824ede31b` |
| `architecture/docs/architecture/v0.8_architecture_addendum.md` | Copied byte-for-byte | `Zetsu/docs/architecture/v0.8_architecture_addendum.md` | `61ded32e2130d7c234c189ea003edb48023db56f56d15657a7af97706833ba01` |
| `architecture/docs/development/development-plan.md` | Copied byte-for-byte | `Zetsu/docs/development/development-plan.md` | `4248e87d627aecbd6d06a856d4fe9dfda497b7d319d87d89e0df02b650e15a7e` |
| `architecture/docs/development/technology-decisions.md` | Copied byte-for-byte | `Zetsu/docs/development/technology-decisions.md` | `ddf96b2b8eb3e4bbfb57f9813c3efbf230f590bd79fb3c04951e70a55a37f46a` |
| `architecture/docs/implementation-status.md` | Copied byte-for-byte | `Zetsu/docs/implementation-status.md` | `3be444f22f4fb6ae1c92695f6e8ef3ea11de3783e2d262b58789b3dfcf818c4f` |
| `architecture/docs/operations/README.md` | Copied byte-for-byte | `Zetsu/docs/operations/README.md` | `824df90991fc8f9c56f8e7ae89066753522c7bedf501a8820234331adacec948` |
| `architecture/docs/security/execution-security-boundaries.md` | Copied byte-for-byte | `Zetsu/docs/security/execution-security-boundaries.md` | `1053470f0f5f44716d21fad543e2987d34845d3222ab93f94e9bdfa502466020` |
| `architecture/docs/security/implementation-security-review.md` | Copied byte-for-byte | `Zetsu/docs/security/implementation-security-review.md` | `9d44f208d6049059da9bb0fe967372571566fd054957af606be50427414cbf10` |
| `architecture/docs/security/threat-model.md` | Copied byte-for-byte | `Zetsu/docs/security/threat-model.md` | `a55aabd0d2158f7270b38d234f7bd8dab645b4ce88aed2e4550d12759e25b6c5` |
| `architecture/requirement-status-overlay.md` | Generated review-package document | Generated for this package; no original project file | `e0cd8d87c7b470c165a5c828fd33ff56e85240d303ad5facd4708e7eac1e452f` |
| `database-and-evidence.md` | Generated review-package document | Generated for this package; no original project file | `24690ec6492c784d1633154ed8a904b754a2ac904de88856affbcd640779178e` |
| `execution-flows.md` | Generated review-package document | Generated for this package; no original project file | `849ca39d0a24f5d0672a8b95e2e32c12207565cec911dd7980a21e377b6a913a` |
| `project-tree.txt` | Generated review-package document | Generated for this package; no original project file | `93f323a974c39f661d02c785c4e6bd09a73aedd86ad91f8ff97035fbc36c2cfa` |
| `security-limitations.md` | Generated review-package document | Generated for this package; no original project file | `8e8b1c6843ae3b0149637b28677b41674d732d64ed284c312be0767f8b5a14cb` |
| `source/.env.example` | Copied byte-for-byte | `Zetsu/.env.example` | `ce01a3498c36e3f23fb26f3ec1d82ef0417583555e9cace7b906e2dc0fa3f828` |
| `source/.gitignore` | Copied byte-for-byte | `Zetsu/.gitignore` | `4d486e3ccd620f110ab307be4c9c68bb08067b35c8204621a71744ec9a3ba6d0` |
| `source/AGENTS.md` | Copied byte-for-byte | `Zetsu/AGENTS.md` | `26a998e7d1a4a5697e2368857fa1fbfb1f629cbc828ecf97d89c96fbde1355a8` |
| `source/README.md` | Copied byte-for-byte | `Zetsu/README.md` | `7c6e4827dadb5cd608a051386a88fbd753550f649f189dc0565b3a1feb5ec179` |
| `source/pyproject.toml` | Copied byte-for-byte | `Zetsu/pyproject.toml` | `f38cbb94bd8ed1f6b55a3f55d8944447fe70b5755df83480ad8183699de17483` |
| `source/scripts/test.sh` | Copied byte-for-byte | `Zetsu/scripts/test.sh` | `5fae4b0de6280db23a4b0b9a15108cbe154d237dfe4ae48226984ec6bbe97206` |
| `source/src/research_core/__init__.py` | Copied byte-for-byte | `Zetsu/src/research_core/__init__.py` | `6b41d777e989376dfce5947da2946c3af8618e973d6f7dd47eaaf4601c0cd924` |
| `source/src/research_core/__main__.py` | Copied byte-for-byte | `Zetsu/src/research_core/__main__.py` | `6fc3600484d9b2c065f11d079b54ab7333d8c1cb77fa0c69e5eb1336f2ff29ff` |
| `source/src/research_core/cli.py` | Copied byte-for-byte | `Zetsu/src/research_core/cli.py` | `0fcae2909ebef288a25889fe8019873da0eedab5132b426eeaf0b5ec5b6d067c` |
| `source/src/research_core/domain.py` | Copied byte-for-byte | `Zetsu/src/research_core/domain.py` | `0c116b47af3af9215a59d719070bdc6736ddb12b57ce2f065b3401092c7bd899` |
| `source/src/research_core/execution.py` | Copied byte-for-byte | `Zetsu/src/research_core/execution.py` | `1e035843ebe2c3fd7aeaf72835baa70a389968f9b785397cea0618802f9a32a5` |
| `source/src/research_core/policy.py` | Copied byte-for-byte | `Zetsu/src/research_core/policy.py` | `bcda7126f3d8a313be3c5266bf62b6584d5c8fb70245d787ecc19af5cdd376c2` |
| `source/src/research_core/store.py` | Copied byte-for-byte | `Zetsu/src/research_core/store.py` | `dad67f6d96b5105e075b13e99c990f0dc01fd3924ac1f7ae6911ad1fdf9824b9` |
| `source/tests/test_foundation.py` | Copied byte-for-byte | `Zetsu/tests/test_foundation.py` | `a0b6c3c4357f97304777dfe3d1000f88ee46b9521ede9f8b1689483d6feeff67` |
| `tests/scripts/test.sh` | Copied byte-for-byte | `Zetsu/scripts/test.sh` | `5fae4b0de6280db23a4b0b9a15108cbe154d237dfe4ae48226984ec6bbe97206` |
| `tests/test-run-output.txt` | Generated test log | Output of `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh` captured during assembly | `63d5707cef13699a9c88ba41dd312b4eaa0769264d36aef9487983dc261b78f7` |
| `tests/test_foundation.py` | Copied byte-for-byte | `Zetsu/tests/test_foundation.py` | `a0b6c3c4357f97304777dfe3d1000f88ee46b9521ede9f8b1689483d6feeff67` |
| `manifest.md` | Generated manifest | This inventory; self-hash omitted to avoid recursion | — |

## Excluded from the package

- Git internals (`.git/`), including credentials/configuration and object database.
- Python `__pycache__` directories and `.pyc` files.
- Virtual environments, local SQLite databases, Evidence artifacts, browser state, and temporary demo outputs.
- Secrets, credentials, tokens, and personal data. `.env.example` contains placeholders only.
- No Git-tracked project source or documentation file was omitted.

At capture, Git listed 26 tracked project files. All were copied to `source/` or
`architecture/` and byte-for-byte verified. Two convenience copies are also present under `tests/`.
