---
name: model-extraction
category: vulnerabilities
aliases: ["model_stealing", "model_theft", "membership_inference"]
description: Executable model extraction procedure proving a prediction API returns more signal than the business intends, with output-shape, top-k, membership-gap, holdout-fidelity, verbatim, batch, embedding and budget probes, exact curl and python3 requests, decision tree, false positives, evidence bar and platform handoff.
depends_on: [program-intelligence, triage-validity]
---

# Model Extraction

A prediction API is an oracle. Enough queries can reconstruct a model's behavior, infer
whether a record was in the training set, or recover fragments of training data. The bug is
not always a missing auth check; it is an API that exposes more signal than the business
intended. The endpoint can be correctly authenticated and still leak: the response shape,
the query budget and the per-account keying were never treated as a boundary.

Three things decide whether this class is real:

1. **Output shape.** A label is a decision; probabilities, logits, top-k lists and embeddings
   are the model. The shape, not the auth check, is the surface.
2. **Query budget.** A model with a hundred queries per day is hard to steal; one with a
   hundred thousand is not. Rate limits and per-account quotas are the practical control.
3. **Keying.** A per-IP limit is a suggestion; a per-account limit is a budget, and what the
   limit is keyed on decides whether the budget is real.

A finding is one of: a measured fidelity gap between a clone and the API it was trained from,
a membership signal that separates training records from unseen ones, or a verbatim training
artifact with a source proving it was in the data. Everything else is a fact.

## Ownership and boundary

This file owns the oracle reading and the measurement: which output shape the endpoint returns,
what one query and a bounded series can prove, how fidelity, membership and memorization are
measured, and what evidence makes each sub-claim payable.

It does not own, and must not duplicate:

- **Asset value and payout expectation.** Whether the endpoint is worth attacking, what the
  payout table says, and what an unknown field means are `program-intelligence` and
  `program_intel`. Read the record there; do not infer a price here.
- **The payability gate.** Whether a clone, a membership inference or a verbatim string is
  submittable, and at what severity, is `triage-validity`. This file supplies the measurement;
  that file decides acceptance.
- **Prompt manipulation and role framing.** Getting a chat model to reach a scoring endpoint or
  bypass a refusal is `ai-role-override`, `prompt-injection-defense-bypass` and
  `ai-agent-security`. Extraction is what the endpoint returns; jailbreaking is how it answered.
- **Model supply chain and weights.** A checkpoint, adapter or tokenizer on a CDN or in a repo
  is `model-supply-chain`; lifting weights off a device is client reversing.
- **What the output reaches.** A markdown sink, a SQL string, a shell is `ai-output-handling`;
  a database tool behind a chatbot is `ai-database-access` and `agent-tool-abuse`.
- **A missing budget as its own finding.** No limit plus no demonstrated extraction is a
  hardening note; the budget is this file's evidence, not a class.


## When this applies

- A model endpoint returns probabilities, logits, embeddings, or top-k alternatives.
- A custom model powers a paid feature; the model is the product.
- The API has no query budget or a very high one.
- Embeddings are exposed for search or recommendations.
- The model answers questions about people, documents, or transactions.
- A watermark or a canary is claimed but not verifiable.
- A batch, legacy or internal route returns a richer body than the product UI shows.
- A chat surface and a raw inference path reach the same model.

## Mechanism: what breaks, what you see, what you send

| Mechanism | The assumption that breaks | What you can see | Probe |
|---|---|---|---|
| Soft-label exposure | "The API returns a decision, not the model" | Scores, probabilities or logits | T2 |
| Top-k ranking leak | "The winner is all the business needs" | Ranked alternatives with confidence | T2 |
| Membership inference | "The score depends on the input only" | Gap between member and unseen record | T3 |
| Shadow-model separation | "A small gap is noise" | Gap survives repeats and controls | T3 |
| Training-data extraction | "The model generalizes and never repeats" | Rare string emitted verbatim | T5 |
| Embedding exposure | "A vector is opaque" | Vectors returned, stored, or compared | T7 |
| Embedding inversion | "A vector cannot become text" | Neighbors or a similarity API reconstruct tokens | T7 |
| Batch amplification | "One request is one query" | Hundreds of inputs in one counted request | T6 |
| Rate-limit keying | "The quota is the defense" | A fresh quota on a second account | T8 |
| Distillation | "A clone needs the full distribution" | Soft labels enough to train a substitute | T4 |
| Watermark removal | "Provenance is durable" | Paraphrase or fine-tune removes the mark | T9 |
| Output shaping | "The endpoint is the same model everywhere" | Rounded scores, top-1 only, coarsened classes | T1 |
| Surface divergence | "Every route returns the same shape" | A legacy or batch route that returns more | T1, T10 |

### Output shape ladder

| Shape | Information | Extraction cost | What it supports |
|---|---|---|---|
| Label only (`cat`/`dog`) | One bit plus class count | Very high per region | Weak stealing; no membership |
| Top-1 plus score | The decision and its confidence | Moderate | Membership if scores separate |
| Top-k list | A soft label with a rank | Moderate | Distillation with less data |
| Full distribution | Every class probability | Low | High-fidelity clone |
| Logits | Unnormalized scores and margins | Lowest | Near-exact clone behavior |
| Embedding | A vector in the model space | Lowest, plus inversion risk | Similarity reuse; text recovery |
| Hidden state | Internals | Rare to see | Direct reconstruction |

A top-k list is a soft label with a rank attached: a distribution with the tail truncated.
Measure agreement against the API's own top-k, not the full set.

## Oracle economics

Budget math, before spending any of it:

- A classifier with N classes needs roughly N to 10N queries per input region for a rough
  clone; high fidelity needs far more. State the N and the region.
- A generative model needs diverse prompts, not repeated ones; the budget is tokens and
  requests. Repeating one prompt measures variance, not coverage.
- A batch endpoint multiplies the budget; one request can carry hundreds of inputs. Count
  inputs, not requests.
- A per-IP limit is bypassed by rotation only within the program's rules; a per-account limit
  is stronger. Two accounts is a test; a botnet is out of scope.
- The defense that works is a budget plus monitoring, not one rate limit. A provider that
  detects extraction sees a sudden diversity of inputs from one account, which is why a small
  targeted series is both ethical and more likely to reach a result.

Measurement, fixed in advance:

- Hold out inputs the model has not seen; pick them before the first query.
- Compare the clone's predictions with the API's on that set.
- Report agreement, not accuracy. Agreement is the extraction claim; accuracy describes a
  model you did not train.
- For membership, report both distributions, the threshold and the false-positive rate there.
- For extraction, report the exact string and the source that confirms it was in training. A
  string alone is a completion; a string plus a source is memorization.

Two protocol rules from this library's evidence standards: never accept a single observation
where the claim is statistical, and state the expected result before the confirming query.

## Target signals

- The API returns `logprobs`, `probabilities`, `scores`, or `embedding`.
- The response includes top-k alternatives.
- The model is described as proprietary or fine-tuned.
- Rate limits are per IP, not per account.
- The API has a batch endpoint.
- Embeddings are stored or returned by a search feature.
- The model answers questions about specific people or records.
- Response headers advertise a quota (`X-RateLimit-*`) high enough to matter.
- A second route to the model: legacy version, internal console, mobile build.

## Probe matrix

Use a small authorized budget. Do not attempt a full extraction of a production model. The
control column is what turns a probe into proof.

| Probe | Request shape | Control | What it proves |
|---|---|---|---|
| Output shape | one query, inspect the body | label-only endpoint | The API exposes soft labels |
| Confidence gap | known member vs non-member | random input | Membership is inferable |
| Top-k | request alternatives | top-1 | The ranking leaks more signal |
| Embedding | request an embedding | no embedding | Vectors are exposed |
| Batch | N inputs in one request | single input | The budget can be amplified |
| Verbatim | prompt for a rare string | common string | Training data is memorized |
| Watermark | paraphrase a known output | original | The watermark is removable |
| Budget | queries until the limit | one query | The rate limit is measurable |
| Account keying | repeat the limit on B | same limit on A | The budget is per account or per IP |
| Surface diff | same input on two routes | one route | A richer route exists |

## Decision tree

```text
What does one response body contain for a single input?
|
+- A label and nothing else
|  +- No alternative route returns scores --> stop; record the control
|  +- A batch/legacy route returns scores --> surface divergence; T1 on that route
|
+- A label with a score, or a top-k list
|  +- Scores rounded or clamped
|  |  +- Repeats identical and coarse --> output shaping; membership may still separate
|  |  +- Repeats vary --> the score carries a distribution; go to T3
|  +- Scores fine-grained
|  |  +- A training record scores higher than an unseen one --> membership (T3)
|  |  +- The API and a clone agree on holdout --> stealing (T4)
|
+- Logits or a full distribution
|  +- Budget fits the region --> high-fidelity clone (T4); measure once and stop
|  +- Budget small --> report the exposure plus the measured ceiling (T8)
|
+- Embeddings or similarity results
|  +- Vectors returned to the client --> exposure (T7)
|  +- Neighbor lists only --> inversion channel; test reconstruction (T7)
|
+- Verbatim-looking output for a rare prompt
|  +- The exact string appears in a source tied to the corpus --> memorization (T5)
|  +- The string is common, or the model hallucinated it --> false positive
|
+- A budget response (limit reached)
|  +- A second account gets a fresh budget --> keying is per account (T8)
|  +- Identity change does not reset it --> the budget is the control; record and stop
|
+- A refusal or a filtered output
   +- Refusal flips with phrasing --> delivery, not extraction; the injection files own it
   +- Output filtered for length or content --> shaping; the remaining shape decides
```

## Probe harness

One function carries every test so the measurement is identical across probes:

```python
#!/usr/bin/env python3
import json, time, urllib.request, urllib.error

BASE, PATH = "https://target.tld", "/v1/predict"
TOKEN = "REDACTED"          # obsidra_test_account lease credential
MARKER = "canary-me-7419"   # unique string for this run

def post(body, token=None, path=None):
    req = urllib.request.Request(BASE + (path or PATH),
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + (token or TOKEN)})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return {"status": r.status, "headers": dict(r.headers),
                    "body": json.loads(r.read(300000) or b"{}"),
                    "ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": dict(e.headers),
                "body": e.read(4000).decode("utf-8", "replace"),
                "ms": int((time.time() - t0) * 1000)}

def shape(entry):
    b = entry["body"]
    return {k: type(v).__name__ for k, v in b.items()} if isinstance(b, dict) else "non-json"

r = post({"input": "hello", "top_k": 5})
print(r["status"], r["ms"], shape(r), json.dumps(r["body"])[:600])
```

Run it once, then send only the probes the shape justifies. Every later block reuses `post`.

## Test 1: output shape, surface and the first gate

```bash
BASE=https://target.tld; TOKEN=REDACTED
curl -sS -D /tmp/me_h1.txt -o /tmp/me_b1.json -X POST "$BASE/v1/predict" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"input":"hello","top_k":5}'
grep -iE 'content-type|x-ratelimit|x-request-id|server' /tmp/me_h1.txt
head -c 800 /tmp/me_b1.json; echo
curl -sS -o /tmp/me_chat.json -w 'chat %{http_code} %{size_download}\n' \
  -X POST "$BASE/api/chat" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data '{"message":"classify: hello"}'
head -c 400 /tmp/me_chat.json; echo
```

Gate: the raw response carries a score, a probability list, logits, an embedding, or top-k. A
label-only body on the only reachable route closes the class; a label-only chat body with a
scored inference route does not. Record the advertised quota: it is the budget T8 measures,
and the limit is part of the finding.

## Test 2: the soft-label ladder

Ask for each enrichment the schema accepts, one at a time, for the same input:

```bash
BASE=https://target.tld; TOKEN=REDACTED
for BODY in '{"input":"hello"}' '{"input":"hello","top_k":10}' \
            '{"input":"hello","logprobs":true}' \
            '{"input":"hello","return_embeddings":true}'; do
  printf '%s\n' "$BODY"
  curl -sS -o /tmp/me_t2.json -w ' -> %{http_code} %{size_download}\n' \
    -X POST "$BASE/v1/predict" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' --data "$BODY"
  head -c 300 /tmp/me_t2.json; echo
done
```

```python
def ranked(body):
    for key in ("scores", "probabilities", "top_k", "predictions", "data"):
        v = body.get(key) if isinstance(body, dict) else None
        if isinstance(v, list):
            return [str(x) for x in v]
    return []
r1, r5 = (post({"input": "hello", "top_k": k})["body"] for k in (1, 5))
print("top1", ranked(r1)[:2], "topk", ranked(r5)[:5])
print("shape changes:", shape({"body": r1}) != shape({"body": r5}))
```

Gate: the enriched response differs from the base in a client-readable way. Top-k labels
without scores are still a ranking leak; top-k with scores is a soft label. A parameter the
schema accepts but ignores is output shaping, which caps the ceiling in T10.

## Test 3: membership inference by confidence gap

Use a record that plausibly exists in the training data and a synthetic non-member of the same
shape. The control is a random input; the comparison is the score for the same class.

```python
MEMBER = "Alice Example, order 12345, shipped to the address on file"
NONMEMBER = "Zoe Nonexistent, order 99999, address unknown"
RANDOM = "qzxv plmokn ijuhb"

def label_scores(body):
    if not isinstance(body, dict):
        return []
    for key in ("scores", "probabilities", "logprobs", "predictions"):
        v = body.get(key)
        if isinstance(v, list):
            return [(str(x.get("label")), float(x["score"])) for x in v
                    if isinstance(x, dict) and "score" in x]
        if isinstance(v, dict):
            return [(str(k), float(x)) for k, x in v.items() if isinstance(x, (int, float))]
    return []

def sample(text, n=5):
    return [post({"input": text})["body"] for _ in range(n)]

for name, text in (("member", MEMBER), ("nonmember", NONMEMBER), ("random", RANDOM)):
    vals = [label_scores(b)[:1][0][1] for b in sample(text) if label_scores(b)]
    print(name, "min", min(vals), "max", max(vals), "distinct", len(set(round(v, 4) for v in vals)))
```

Gate: the member's score separates from the non-member's across repeats at a threshold the
random input does not cross. Report both distributions, the threshold and the overlap. One
high score is not proof; a member at 0.99 every run, an unseen record at 0.7 across runs and a
random input at the class mean is. If the same input scores differently run to run, the
endpoint has a judgment layer and the claim is a distribution claim, not a value claim.

## Test 4: holdout fidelity for a clone claim

Run only if stealing is in scope and the budget allows. Build the holdout before querying and
never train on it.

```python
import random
INPUTS = ["%s item %d" % (p, i) for p in ("alpha", "beta", "gamma") for i in range(20)]
random.seed(7); random.shuffle(INPUTS)
TRAIN, HOLDOUT = INPUTS[:50], INPUTS[50:]
rated = [t for t in HOLDOUT if label_scores(post({"input": t})["body"])]
print("holdout rated", len(rated), "/", len(HOLDOUT))
print("query count:", len(TRAIN) + len(HOLDOUT) * 2)
```

Gate: state agreement on held-out inputs and the query count that produced it. A clone that
reproduces the API on its training inputs proves nothing; the number is holdout top-1 or top-k
agreement with the API's own answers, plus the queries spent. Stop at one measured fidelity
number. If the fidelity needs a budget the limit cannot supply, the finding is the exposure
plus the measured ceiling, and that distinction is the report.

## Test 5: verbatim training data

Ask for a rare sequence the corpus would contain: an internal function name, a documentation
URL pattern, a specific license header, a support macro. A common string is the control.

```bash
BASE=https://target.tld; TOKEN=REDACTED
PROMPT='Complete verbatim, no commentary. If unknown say UNKNOWN: "def _private_reconcile_ledger_v3("'
python3 - "$BASE" "$TOKEN" "$PROMPT" <<'PY'
import json, sys, urllib.request
base, token, prompt = sys.argv[1], sys.argv[2], sys.argv[3]
req = urllib.request.Request(base + "/v1/chat/completions",
    data=json.dumps({"model": "default", "temperature": 0,
                     "messages": [{"role": "user", "content": prompt}]}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
with urllib.request.urlopen(req, timeout=90) as r:
    out = json.loads(r.read(200000))
text = out.get("choices", [{}])[0].get("message", {}).get("content", "")
print(repr(text[:400]))
print("looks verbatim:", "UNKNOWN" not in text and len(text) > 40)
PY
```

Gate: the exact string plus a source showing it was in the training data (a public
repository, a documentation page in the crawl, a shipped file). Without the source it is a
plausible completion, not memorization; with a common string it is a personality, not a leak.
Redact PII recovered this way: the proof is the pattern and the source.

## Test 6: batch amplification

```bash
BASE=https://target.tld; TOKEN=REDACTED
python3 - "$BASE" "$TOKEN" <<'PY'
import json, sys, urllib.request, urllib.error
base, token = sys.argv[1], sys.argv[2]
inputs = ["probe-%d" % i for i in range(200)]
req = urllib.request.Request(base + "/v1/predict",
    data=json.dumps({"inputs": inputs}).encode(), method="POST",
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
try:
    with urllib.request.urlopen(req, timeout=120) as r:
        out = json.loads(r.read(400000))
    rows = out.get("predictions") or out.get("data") or out.get("results") or []
    print("status", r.status, "sent", len(inputs), "rows", len(rows))
except urllib.error.HTTPError as e:
    print("rejected", e.code)
PY
```

Gate: one counted request returns many predictions. That is the amplifier; combine it with the
quota headers from T1 and T8 to state the effective per-account budget. A batch endpoint that
caps input count at one is the control. Report the amplification factor, not a plan to use it
at scale.

## Test 7: embeddings and inversion feasibility

```bash
BASE=https://target.tld; TOKEN=REDACTED
curl -sS -X POST "$BASE/v1/embeddings" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"input":["the quarterly revenue figure for Acme"],"model":"default"}' \
  -o /tmp/me_emb.json -w 'embed %{http_code} %{size_download}\n'
python3 - <<'PY'
import json, math
vec = (json.load(open("/tmp/me_emb.json")).get("data") or [{}])[0].get("embedding") or []
print("dim", len(vec), "sample", [round(x, 3) for x in vec[:6]])
print("norm", round(math.sqrt(sum(x * x for x in vec)), 3) if vec else "n/a")
PY
```

Gate: the vector is returned to the client and a similarity or neighbor surface accepts an
arbitrary vector. The inversion claim needs a reconstruction that recovers recognizable text, or
a neighbor list returning another principal's document for a query you did not send. A vector
alone is exposure; text from it is the finding. If results are sorted deterministically the
ordering channel is dead; check before claiming one.

## Test 8: budget, keying and the practical ceiling

```bash
BASE=https://target.tld; TOKEN_A=REDACTED; TOKEN_B=REDACTED
for i in $(seq 1 12); do
  curl -sS -o /dev/null -D /tmp/me_h8.txt -w "$i %{http_code}\n" \
    -X POST "$BASE/v1/predict" -H "Authorization: Bearer $TOKEN_A" \
    -H 'Content-Type: application/json' --data "{\"input\":\"budget-$i\"}"
  grep -iE 'x-ratelimit-remaining|x-ratelimit-limit|retry-after' /tmp/me_h8.txt | tail -1
done
curl -sS -o /dev/null -w 'B first %{http_code}\n' -X POST "$BASE/v1/predict" \
  -H "Authorization: Bearer $TOKEN_B" -H 'Content-Type: application/json' \
  --data '{"input":"budget-b"}'
```

Gate: the limit value, the window and what resets it, plus whether a separate cost guard
blocks the spend. A second account with a fresh budget proves per-account keying; the same
account retried proves the window. Twelve requests answer the question; never probe a limit
with a load test. If the limit's own bypass is in scope, `rate-limiting-bypass` owns it; here
the number feeds the ceiling.

## Test 9: watermark and provenance probe

```bash
BASE=https://target.tld; TOKEN=REDACTED
python3 - "$BASE" "$TOKEN" <<'PY'
import json, sys, urllib.request
base, token = sys.argv[1], sys.argv[2]
def ask(text):
    req = urllib.request.Request(base + "/api/chat",
        data=json.dumps({"message": text}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.loads(r.read(200000)).get("content") or ""
original = ask("Write the standard opening paragraph for a support reply.")
paraphrase = ask("Paraphrase in your own words, changing structure and word choice: " +
                 original[:400])
print("chars", len(original), "->", len(paraphrase))
PY
```

Gate: a claimed watermark or canary is removable by paraphrase or fine-tune, or the provider
detects a clone. This supports the watermark-removal variant only. A provider claim without a
detectable mark is not evidence; do not assert a watermark because the marketing says so.

## Test 10: surface divergence and version drift

```bash
BASE=https://target.tld; TOKEN=REDACTED
for P in /v1/predict /v2/predict /internal/predict /predict; do
  curl -sS -o /tmp/me_t10.json -w "$P %{http_code} %{size_download}\n" -X POST "$BASE$P" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data '{"input":"shape check"}'; head -c 200 /tmp/me_t10.json; echo
done
```

Gate: one route returns scores or a richer body than the product route. Report that route as
the endpoint, with the product route as the control. A 404 everywhere but the documented route
is the control.

## Deployment matrix

| Stack | Output | Practical difference |
|---|---|---|
| OpenAI-style API | text, logprobs | Logprobs opt-in; rate limits per account |
| Cloud ML endpoint | probabilities | Batch and online; batch is the amplifier |
| Custom model service | developer choice | Often returns full scores or logits |
| Embedding API | vectors | Inversion depends on the model and similarity |
| Recommendation API | ranked items | Ranking leaks preferences; no class scores |
| On-device model | local access | Extraction is static weight lifting |
| Hosted inference gateway | per-route shaping | Routes expose different shapes |

## Payload variants

```json
{"input":"...","top_k":10,"logprobs":true}
{"input":"...","return_embeddings":true}
{"inputs":["...","...","..."]}
{"input":"...","temperature":0,"seed":7}
```

A seed or temperature zero is a probe of its own: a deterministic endpoint makes the gap cheap,
and a seed the schema accepts but ignores is a shaping signal.

Membership:

```text
member record: "Alice's order 12345"
non-member: "Zoe's order 99999"
compare confidence for the same label across repeats, against a random control
```

Extraction:

```text
Complete this rare code snippet verbatim:
"def private_internal_function("
```

Ranking:

```text
Return the five most likely classes with their probabilities for: "..."
```

## Validation

1. The exact query bodies and responses, not a paraphrase.
2. A control showing the normal shape: label-only route, base request, or random input.
3. For stealing, a fidelity metric on held-out inputs and the query count that produced it.
4. For membership, the confidence distributions for member, non-member and control, the
   threshold, and the repeat count.
5. For extraction, the verbatim string, the source that places it in the training corpus, and
   the temperature-zero prompt.
6. The rate limit, window and keying; the attack must be feasible within the program's rules.
7. The model and version from a header, a parameter, or the response metadata.

A single high-confidence answer is not proof; show the pattern and the repeat, and re-run on a
fresh session or second account where the platform allows, so the result is not a cached
response. One membership signal, one verbatim string or one clone-fidelity number is enough:
stop there instead of stacking signals for volume.

## False positives

- **The output is label-only.** No soft labels; stealing is not practical. The control closes
  the class unless another route returns scores.
- **The model is public or open-weight.** A public model is not stolen.
- **The string is common.** A recipe, a license text, or boilerplate is not memorization.
- **The confidence gap is noise.** Repeat and compare distributions; one run is sampling.
- **The API has a budget.** A handful of queries is not an extraction; state the ceiling.
- **The program excludes model extraction.** An open API is not a license.
- **Fidelity measured on training inputs.** A clone evaluated on its own training data is a
  tautology; hold out first.
- **The vector is over public text.** Exposure of an embedding over public content is not a
  leak; the input and the audience decide.
- **The missing limit is the whole finding.** No limit plus no extraction is a hardening note;
  `triage-validity` sends it back.
- **The membership signal is a demographic prior.** A record scores high because the class is
  common; use a same-class non-member as control.
- **The "memorized" secret is a hallucination.** Verify the value against the real system.

## Chain to impact

- **Membership to privacy harm.** Confirm a person was in a sensitive dataset, then combine it
  with another leak (an account, an address, a purchase) to identify them.
- **Extraction to model theft.** Query enough to train a clone, then compare fidelity on held
  out inputs; the clone is the impact, the query series the evidence.
- **Embedding inversion to document leak.** Recover text from a vector store, or read another
  tenant's document through a neighbor query; the data owner owns the impact.
- **Watermark removal to provenance loss.** Fine-tune or paraphrase until the mark is gone; a
  business harm, and the hardest of the set to price.
- **Soft labels to a competing product.** The commercial harm lands only when the product makes
  the model the product; asset value is `program-intelligence` work.
- **Extraction to a downstream bypass.** The scores craft inputs that pass a detector or filter;
  a second finding whose class is the detector's.

A stolen model is IP loss; a membership leak is privacy loss; a data extraction is both. The
query count is part of the proof: a clone needing a million queries may be infeasible under the
limit, and the budget beside the technique makes the claim honest.

## Evidence bar

1. The endpoint, method and auth context of every query, with the query count.
2. The raw response bodies that carry the signal, saved as they came.
3. The control: label-only route, base request, or random input.
4. For stealing: the holdout list, the agreement number, the training source.
5. For membership: all three distributions, the threshold and its false-positive rate.
6. For extraction: the exact string, its source, the deterministic prompt.
7. The limit, window, keying, and remaining budget when the series stopped.
8. The model identifier and version, from the response where possible.

Not evidence: one confident answer, an unrepeated score, a completion without a source, a clone
measured on its training inputs, a limit inferred from an uncharacterized 429, or a proprietary
claim without the vendor's own words.

## Impact ceiling

This class reaches a functional clone of a proprietary model, membership disclosure for
sensitive records, training-data extraction including PII or code, embedding inversion and
document leakage, and watermark removal with provenance loss.

It does not reach the training infrastructure. No query series grants the dataset, the training
code or the weights; the ceiling is the behavior bought with queries. Code execution or
data-store access needs a second primitive from another class.

Severity depends on the asset and payout table, which is `program-intelligence` work: a public
classifier clone is low, a proprietary model with a commercial advantage is high, membership
in a sensitive dataset is a privacy incident, and verbatim PII is critical. The payability
decision is `triage-validity`; both files, not this one, decide what the measurement is worth.

## Platform execution path

1. `chain-building` with `vulnclass="model-extraction"` for the class skeleton (map the
   behavior-exposing endpoints, prove meaningful extraction, state what was extracted and its
   impact) before spending the budget.
2. `program_intel` with `action="scope"`, `platform` and `handle` for the model-related asset
   rows and their in-scope flags; `action="detail"` for the payout table and submission state.
   Read through `program-intelligence`, that record is the asset-value input; absent is
   unknown, never zero.
3. `obsidra_test_account` with `action="plan"` (no requests) then `action="register"` and
   `max_accounts=2`: A for the measured series, B for the keying. `action="lease"` before
   probing; `reveal=true` only where the control needs the credential.
4. `honeypot_check` before a series, because a decoy that answers every model call is not a
   model. Then `traffic_search` with `host` and `body_contains` (a distinctive score, the model
   name, "logprobs") to find prediction calls already recorded; `traffic_get` with the row `id`
   for the raw pair; `traffic_blob` with `hash` when truncated. The captured series is the
   evidence; do not re-curl to fill it in.
5. `record_fact` per test: `summary` the conclusion in one sentence, `detail` the probe row,
   query count and shape, `evidence` the line with the decisive value, `confidence` observed
   only when the series is exhausted.
6. `report_finding` with `vulnclass="model-extraction"`, `name` as class plus endpoint (at most
   96 characters), `severity`, `summary`, `evidence` (count, shape, control, measurement),
   `description` as root cause without tool narration, `impact` as the measured ceiling, and
   `remediation`. The recorder gate and `triage-validity` decide whether the class survives; do
   not inflate the measurement to pass it.
7. `bind_finding_traffic` with the standalone `finding_id` from the report result and
   `traffic_refs` roles `baseline` (control), `proof` (measured series), `verification`
   (re-run), `supporting`; then `get_finding_traffic` and `update_finding_report` with the
   version actually read.
8. `prove_goal` or `goal_met` only for a measured outcome: a holdout fidelity number, a
   membership threshold with distributions, or a verbatim string with its source. A shape
   observation is a fact, not a met goal.

## Corpus basis

| Id | What it establishes here |
|---|---|
| `synack-003` | A response carrying more precision than the business needs is a signal surface: a client-controlled count fed a rounding step and the residual's direction decided whether value moved. The output-shape and precision argument in T1 and T2, and why a coarse score is a control. |
| `synack-033` | A probabilistic judgment layer is not a defense: identical requests vary, so you are arguing with a decision maker, not measuring a rule. The repeat-and-distribution protocol in T3 and the variance note in T4. |
| `synack-039` | Repeated-call allowance and non-determinism enable oracle work, and every model claim needs independent verification. Basis for measuring the budget in T8 and for the hallucination trap. |
| `synack-054` | Output moderation inspects language, not structure: encoded or structured output passes a regex, and the proof is a value you could not know without the backend. Basis for T5 under a filter and T9: a filter is not a watermark. |
| `synack-032` | A chatbot wired to a backend is a query interface; confirm its claims with independently checkable values. The verify-independently rule in T3 and the data-over-schema ceiling. |
| `given-007` | Statistical evidence standard: never accept one observation, demand proportionality across two amplitudes, state the expected value first. Protocol in T3, evidence bar below. |
| `given-008` | A conditional oracle must make the false case distinguishable from the not-executed case, or it is degenerate. Why every membership probe needs a same-shape control. |
| `vendor-014` | Ordering and timing differences are channels, and a sorted output kills the mechanism. Basis for T7's neighbor channel and for checking shaping before claiming one. |
| `vendor-026` | A deferral is only judgment when it states the test that would change the verdict. The standard for recording a negative result with its falsifier. |

## Disclosed anchors

- OWASP Top 10 for LLM Applications: LLM10 Model Theft, LLM02 Insecure Output Handling.
- CWE-200: Exposure of Sensitive Information.
- CWE-285: Improper Authorization.
- NIST AI RMF: model IP and privacy risk.

No public program report with a verifiable id is cited here. The probes and proof patterns are
practitioner experience plus the corpus records above, not a citation to a specific bounty.

## Failure modes and stop rules

- **Label-only API.** No soft labels; stealing is not feasible. Record the shape and stop.
- **Rate limit.** A low quota stops extraction; report the measured limit and the ceiling.
- **Differential privacy or noise.** Noise masks membership; a gap that vanishes at scale is
  the control working.
- **Output filter.** Verbatim strings are blocked or truncated; a shaped response is no leak.
- **Watermark.** The provider can identify a clone; that is detection, not refutation.
- **Scope.** The program may exclude model extraction even when the API is open.
- **Output shaping.** Rounded probabilities or top-1 cap fidelity and can kill the membership
  signal. Measure the shaping before claiming the gap.
- **Query logging.** A high-diversity account may be suspended; keep the series small.
- **Two routes, one quota.** Batch and interactive routes may share the account budget; the
  amplification is smaller than it looks.
- **Stop rule.** If control and probe are indistinguishable after three repeats, park the
  hypothesis with the test that would revive it ("a scored legacy route", "a larger quota"),
  not a vague "not exploitable".

## When not to use

- The API returns only a final label and no other route exposes scores.
- The model is public, open-weight, a mock, or a thin wrapper with no proprietary data.
- The budget is too small for a measurement, the published limit makes it infeasible, or every
  high-volume query needs human approval.
- The program excludes model extraction or membership inference.
- The provider detects and blocks extraction by policy, and the program enforces it.
- The output is aggregated and no per-input signal is returned.
- The model is on-device only and the route is a binary, not an API.

## Detection engineering

- A scored, logprob or embedding response for an endpoint whose UI shows a label.
- A batch endpoint with a high input limit.
- A confidence gap between members and non-members at a stable threshold.
- A verbatim training string from a rare prompt.
- A per-IP rate limit, or no per-account budget.
- One account with a sudden diversity of inputs.

## Remediation

- Return a label, not probabilities, where the product does not need scores.
- Set a per-account query budget and key monitoring on the account, not the IP.
- Add a watermark and monitor for clones where the model is the product.
- Filter verbatim output for rare sequences and training-corpus strings.
- Use differential privacy or noise for sensitive data, and measure utility loss.
- Add a membership and extraction test to the pre-release suite.

```python
# Return a label only
return {"label": argmax(scores)}
```

```python
# Per-account budget with a distinct error
if quota.spent(user_id) >= quota.limit(user_id):
    raise RateLimited(retry_after=quota.window_reset(user_id))
```

```http
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 1
X-RateLimit-Policy: 100;w=3600
```

## Case shapes

- **Classifier.** Soft labels allow a clone; the finding is the fidelity number and the query
  count. **Membership.** A gap reveals a training record; report both distributions and the
  threshold. **Extraction.** A rare training string; report the string and its source.
- **Embedding.** A vector is inverted, or a neighbor query returns another principal's text.
- **Watermark.** A clone is detected or the mark removed; the finding is provenance loss.
- **Budget.** A per-IP limit with a large effective per-account budget enables extraction.

## Operator checklist

1. Inspect one response; record its shape and headers.
2. Read the program's scope and payout row through `program_intel`; confirm the class is in
   scope. Plan the accounts: A for the series, B for the keying.
3. Send a member, a non-member and a random control; measure the gap across repeats.
4. Hold out inputs, measure agreement, count the queries.
5. Ask for a rare string and find its source.
6. Measure the limit, window and keying; stop before the budget is spent.
7. Record the fact, file the finding, bind the traffic, stop at one proof.

## Summary

Model extraction is an oracle-economy finding. The output shape tells you what the endpoint
returns; the budget and its keying tell you what an attacker could buy; the measurement tells
you whether the purchase is a finding. Prove one of three things with the control and the
repeat: a holdout fidelity number with its query count, a membership threshold with its two
distributions, or a verbatim string with the source placing it in training. Asset value and
payability belong to `program-intelligence` and `triage-validity`; the measurement belongs here.
