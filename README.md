# Password Strength Service

[![CI](https://github.com/xlemii/password-strength-service/actions/workflows/ci.yml/badge.svg)](https://github.com/xlemii/password-strength-service/actions/workflows/ci.yml)

A production-ready microservice that assesses password strength. It exposes a single
HTTP endpoint that accepts a username, email and password, and returns a structured
assessment: a 0–100 score, a strength category, detected issues and actionable
recommendations.

## Table of contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Evaluation algorithm](#evaluation-algorithm)
- [Design decisions](#design-decisions)
- [Assumptions](#assumptions)
- [Getting started](#getting-started)
- [Docker](#docker)
- [Testing](#testing)
- [API documentation](#api-documentation)
- [Security notes](#security-notes)
- [Future improvements](#future-improvements)

## Overview

| | |
|---|---|
| Language | Java 21 |
| Framework | Spring Boot 3.5 |
| Build | Maven (wrapper included) |
| Tests | JUnit 5, MockMvc, AssertJ — 89 tests |
| Container | Multi-stage Dockerfile, non-root runtime |

The service is stateless and holds no data: nothing is persisted, the password is
never logged and never echoed back in any response.

## Architecture

```
io.github.xlemii.passwordstrength
├── api/                          web layer
│   ├── PasswordAssessmentController
│   ├── dto/                      request/response records + Bean Validation
│   └── error/                    global exception handler (RFC 9457 problem details)
├── config/                       Jackson hardening, externalized policy properties
└── evaluation/                   domain layer — no Spring Web dependencies
    ├── PasswordEvaluationService  orchestration + scoring
    ├── EntropyEstimator
    ├── analyzer/                  one class per check (strategy pattern)
    ├── model/                     immutable records and enums
    └── support/                   word list loading, Levenshtein distance
```

The web layer knows nothing about how passwords are evaluated; the evaluation layer
knows nothing about HTTP. Each analyzer implements a single `PasswordAnalyzer`
interface and is discovered by Spring as a bean — adding a new check means adding
one class and its test, with no changes to the scoring engine (open/closed
principle). All dependencies are injected through constructors.

## Evaluation algorithm

The score combines an entropy baseline with pattern-based penalties and hard caps.
Neither entropy nor rules alone are sufficient: entropy overrates structured
passwords (`aaaaaaaA1!` looks random to a pool calculator), while composition rules
overrate mangled common passwords (`P@ssw0rd` satisfies every regex).

1. **Baseline** — entropy is estimated as `length × log2(poolSize)`, where the pool
   is the union of character classes actually used (26 lower + 26 upper + 10 digits
   + 33 ASCII specials + 100 for non-ASCII/emoji). 80 bits maps to a baseline of 100.
2. **Penalties** — each analyzer subtracts points for predictable structure:

   | Check | Issue code(s) | Effect |
   |---|---|---|
   | Length below minimum (8) | `TOO_SHORT` | 8 pts per missing char + cap 30 |
   | Missing character class | `NO_LOWERCASE`, `NO_UPPERCASE`, `NO_DIGIT`, `NO_SPECIAL_CHARACTER` | 5 pts each |
   | Runs of identical chars (≥3) | `REPEATED_CHARACTERS` | up to 25 pts |
   | Sequences (`abc`, `321`) | `SEQUENTIAL_CHARACTERS` | up to 20 pts |
   | Keyboard walks (`qwerty`, `1qaz`) | `KEYBOARD_SEQUENCE` | 15 pts |
   | Top-10k breached password (incl. leetspeak variants) | `COMMON_PASSWORD` | **cap 5** |
   | Embedded dictionary word (≥5 chars) | `DICTIONARY_WORD` | 10 pts |
   | Contains username / email local part | `CONTAINS_USERNAME`, `CONTAINS_EMAIL_LOCAL_PART` | 40 pts + **cap 25** |
   | Near-variant of username / email (Levenshtein ≥ 0.75) | `SIMILAR_TO_USERNAME`, `SIMILAR_TO_EMAIL` | 30 pts + **cap 30** |
   | Entropy below 35 bits | `LOW_ENTROPY` | informational (baseline already low) |

3. **Caps** — fatal findings clamp the final score. A password on a breach list is
   effectively already cracked; per NIST SP 800-63B, the blocklist check outweighs
   any composition property, so no amount of length can make `P@ssw0rd123!` look strong.

Final score = `clamp(baseline − Σ penalties, 0, min(caps))`, then bucketed:

| Score | Category |
|---|---|
| 0–19 | `VERY_WEAK` |
| 20–39 | `WEAK` |
| 40–59 | `FAIR` |
| 60–79 | `STRONG` |
| 80–100 | `VERY_STRONG` |

All analyzers always run, so the client receives complete feedback in one round
trip instead of fixing issues one at a time.

### Data sets

- `common-passwords.txt` — top 10,000 passwords from the xato-net corpus
  ([SecLists](https://github.com/danielmiessler/SecLists)).
- `dictionary-words.txt` — 3,000 most frequent English words of 4+ characters
  ([google-10000-english](https://github.com/first20hours/google-10000-english)).

Both are plain classpath resources and can be swapped per environment via
`password-policy.*` properties without a code change.

## Design decisions

- **Strategy pattern for checks** — each check is a small, independently tested
  class; the scoring engine consumes `List<PasswordAnalyzer>`. Extending the
  evaluation never touches existing code.
- **Entropy as baseline, not verdict** — see algorithm above. Full attacker-aware
  entropy modelling (zxcvbn-style) was deliberately rejected as unnecessary
  complexity; the penalty/cap model captures the same intent in far less code.
- **Assessment ≠ policy enforcement** — a 3-character password is a *valid request*
  (it scores ~0 with clear feedback). Validation rejects only unusable or abusive
  input: blank fields, invalid email, payloads over limits.
- **128-character password limit** — analysis is CPU-bound (substring scans,
  Levenshtein); the limit prevents megabyte-payload abuse while far exceeding any
  password manager's defaults.
- **Duplicate JSON keys rejected** — Jackson's default last-wins behaviour lets
  `{"password":"a","password":"b"}` present different values to different parsers.
  Strict duplicate detection turns this into a 400.
- **RFC 9457 problem details** for all errors — machine-readable, consistent, and
  they never echo submitted values (a validation error must not leak the password
  into logs or responses).
- **No new runtime dependencies** — Levenshtein is ~20 lines; pulling in
  commons-text for it would grow the supply-chain surface of a security-facing
  service for no benefit.
- **POST, never GET** — the payload contains a credential; it must not appear in
  URLs, access logs or browser history. The endpoint returns 200 (assessment
  computed, nothing persisted) rather than 201.

## Assumptions

- Username and email are **required**: the evaluation compares the password against
  them, and skipping those checks silently would overstate strength.
- Email validation uses Bean Validation's `@Email` (permissive by design — the
  address is an evaluation input here, not a deliverable mailbox).
- Whitespace-only passwords are rejected as client errors rather than assessed.
- Unicode passwords are fully supported; length is counted in code points, so an
  emoji is one character, and non-ASCII characters raise the entropy estimate
  conservatively.
- TLS termination, authentication and rate limiting live at the gateway/ingress in
  the target environment (see [Security notes](#security-notes)).

## Getting started

Requirements: **JDK 21**. Maven is provided by the wrapper
(use `mvnw.cmd` instead of `./mvnw` on Windows).

```bash
# run tests
./mvnw verify

# start locally (http://localhost:8080)
./mvnw spring-boot:run
```

Try it:

```bash
curl -X POST http://localhost:8080/api/v1/password-assessments \
  -H "Content-Type: application/json" \
  -d '{"username":"okenobi","email":"o.kenobi@jedi-council.com","password":"Hello there!"}'
```

## Docker

```bash
docker build -t password-strength-service .
docker run --rm -p 8080:8080 password-strength-service
```

The image is built in two stages (Maven build → JRE-only Alpine runtime), runs as a
non-root user and ships a container `HEALTHCHECK` wired to the Spring Actuator
liveness probe. Readiness/liveness endpoints for orchestrators:

- `GET /actuator/health/liveness`
- `GET /actuator/health/readiness`

## Testing

```bash
./mvnw test
```

89 tests across three levels:

- **Unit** — every analyzer, the entropy estimator, the scoring engine and support
  classes, with in-memory word lists (no Spring context, milliseconds per test).
- **Web slice** (`@WebMvcTest`) — request mapping, Bean Validation, error
  translation, content-type negotiation, duplicate-key rejection; the evaluation
  service is mocked.
- **Integration** (`@SpringBootTest`) — full context with the real word lists,
  pinning end-to-end behaviour for representative inputs including unicode, emoji
  and the maximum-length boundary.

## API documentation

### `POST /api/v1/password-assessments`

Assesses a password in the context of the user's identifiers.

**Request** (`application/json`):

| Field | Constraints |
|---|---|
| `username` | required, non-blank, ≤ 64 chars |
| `email` | required, well-formed email, ≤ 254 chars |
| `password` | required, non-blank, ≤ 128 chars |

```json
{
  "username": "okenobi",
  "email": "o.kenobi@jedi-council.com",
  "password": "Hello there!"
}
```

**Response `200 OK`:**

```json
{
  "score": 81,
  "strength": "VERY_STRONG",
  "entropyBits": 76.9,
  "issues": ["DICTIONARY_WORD", "NO_DIGIT"],
  "feedback": [
    "Password contains the dictionary word \"hello\".",
    "Password contains no digits."
  ],
  "recommendations": [
    "Prefer several unrelated words or a generated password over a single dictionary word.",
    "Add digits to increase the search space for attackers."
  ]
}
```

A breached password is capped regardless of composition:

```json
{
  "score": 0,
  "strength": "VERY_WEAK",
  "entropyBits": 52.6,
  "issues": ["COMMON_PASSWORD"],
  "feedback": ["Password matches a list of commonly used, breached passwords."],
  "recommendations": ["Choose a password that is not on public breach lists; consider a generated passphrase."]
}
```

**Error responses** are RFC 9457 problem details:

| Status | When |
|---|---|
| `400` | validation failure, malformed JSON, duplicate JSON properties |
| `404` | unknown path |
| `405` | method other than POST |
| `415` | content type other than `application/json` |
| `500` | unexpected error (generic message; details only in server logs) |

```json
{
  "type": "about:blank",
  "title": "Validation failed",
  "status": 400,
  "detail": "One or more request fields are invalid.",
  "instance": "/api/v1/password-assessments",
  "errors": [
    {"field": "email", "message": "email must be a well-formed email address"},
    {"field": "username", "message": "username is required"}
  ]
}
```

## Security notes

- The password is never logged, never persisted and never included in any response
  or error message.
- Server errors expose no stack traces or internal messages
  (`server.error.include-*: never` + generic problem details).
- Strict JSON parsing closes the duplicate-key smuggling vector.
- The runtime container is JRE-only Alpine and runs as a non-root user.
- Deploy behind TLS; the request body contains a credential in transit.

## Future improvements

- **Have I Been Pwned k-anonymity check** — query the HIBP range API (first 5 SHA-1
  chars only) to detect breached passwords beyond the embedded top-10k list.
- **OpenAPI spec** — springdoc-openapi for generated, always-current API docs.
- **Rate limiting** at the service level (e.g. Bucket4j) if no gateway provides it.
- **Localized feedback** via message bundles; issue codes are already
  machine-readable to support client-side translation.
- **Configurable scoring weights** — penalties are constants today; exposing them
  as properties would allow per-tenant policies.
- **Metrics** — Micrometer counters for strength distribution to observe real-world
  password quality trends (never the passwords themselves).
