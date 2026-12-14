---
name: model-supply-chain
category: vulnerabilities
aliases: ["ai_supply_chain", "model_poisoning_artifact", "pickle_deserialization"]
description: Malicious model weights, pickle deserialization, typosquats, and unsigned model artifacts
depends_on: []
---

# Model Supply Chain

A model is an executable artifact. PyTorch checkpoints are pickles; pickle
loads execute code. A Hugging Face repo can ship a custom Python module; a
model card can ask for `trust_remote_code=True`. A typosquatted package or an
unsigned artifact can run on the training host before the model ever predicts.

## When This Applies

Use this file when any of these are true:

- The app downloads model weights from a hub or a registry.
- The stack uses `torch.load`, `pickle.load`, `joblib`, or `dill`.
- A model repo includes `.py` files or `trust_remote_code=True`.
- A dependency or a model is installed by name, not by hash.
- A model is fine-tuned or converted by a third party.
- A model is served through Ollama, MLflow, or a custom registry.

## Mechanics and Parser Model

Artifact formats:

| Format | Risk |
| --- | --- |
| PyTorch `.pt`/`.bin` | Pickle; arbitrary code on load |
| Pickle `.pkl` | Arbitrary code on load |
| Joblib | Pickle |
| Safetensors | Data only; no code |
| ONNX | Model graph; custom ops can run native code |
| TensorFlow SavedModel | Graph plus custom ops |
| GGUF | Data plus metadata; no code |
| Python module | Imports run code |

`torch.load` uses pickle by default; `weights_only=True` restricts it in
newer versions. `pickle.load` is always unsafe on untrusted data.
`safetensors` was designed to avoid code execution.

Hugging Face adds a second path: `trust_remote_code=True` runs the repo's
Python. A model card can instruct the user to enable it. A malicious repo can
also exploit a dependency or a tokenizer.

Typosquatting is the third path. A package or a model name that is one
character off can be installed by a CI job. Dependency confusion can pull an
internal name from a public registry.

Pickle model: a pickle is a stack-based program. `GLOBAL` loads a callable,
`REDUCE` calls it, `BUILD` sets state. A malicious pickle can call
`os.system`, open a socket, or write a file. `torch.load` uses pickle for the
whole checkpoint in older versions; `weights_only=True` restricts the globals.

Safetensors stores tensors and metadata; it does not execute code. ONNX stores
a graph; a custom op can run native code. SavedModel can include assets and
custom ops. A Python module in a model repo is code by definition.

Trust boundaries: the model name, the repo owner, the file format, the load
call, and the host. A trusted name with an unsigned artifact is not a trust
boundary; a hash is.

An artifact hash is not enough if the source is compromised; it proves the
bytes, not the intent. A signature from a trusted publisher and a review are
stronger.

Format details: a `.bin` file may be a pickle or a safetensors file with a
different extension. Inspect the magic bytes, not the name. A `.pt` can be a
zip archive with a pickle inside.

Pickle opcodes to look for: `GLOBAL`, `INST`, `OBJ`, `REDUCE`, `BUILD`, and
`STACK_GLOBAL`. A scanner flags these; a manual review confirms the callable.
A pickle that only contains tensors is still a pickle; prefer safetensors.

A trusted publisher is a process, not a name. Verify the signing key, the
repo owner, and the review. A lookalike owner can publish a model with the
same name.

A model card is part of the artifact. It can instruct the user to disable a
safety check, enable remote code, or run a setup script. Treat the card as
untrusted documentation.

## Target Signals

- A model download URL or a hub repo.
- `trust_remote_code=True` in the code.
- `torch.load` without `weights_only=True`.
- A `.py` file in a model repo.
- A model installed by name without a hash.
- A custom op in an ONNX or a SavedModel.
- A model card that asks for elevated permissions.

## Probes

Use a test host and a test model. Do not load an untrusted artifact on a
production machine.

| Probe | Action | Control | What it proves |
| --- | --- | --- | --- |
| Pickle scan | `picklescan` on the artifact | a safetensors file | The artifact has code |
| Load in sandbox | load the model in a VM | no network | The payload executes |
| Repo files | list the repo | weights only | A `.py` module is present |
| Trust flag | search for `trust_remote_code` | false | The app runs remote code |
| Hash | compare the artifact hash | a pinned hash | The artifact is mutable |
| Signature | verify the model signature | unsigned | The source is unverified |
| Typosquat | check the package name | the official name | A lookalike is installed |
| Dependency | `pip-audit` | a clean env | A vulnerable dependency |
| Model card | read the card | no instructions | The card asks for trust |
| Tokenizer | load in a sandbox | no network | The tokenizer runs code |

A scanner hit is a lead; loading in a sandbox is the proof.

Test plan:

1. Identify the artifact and the load call.
2. Scan the pickle and the repo files.
3. Check the hash and the signature.
4. Load in a sandbox with no credentials.
5. Record the execution and the host.
6. Stop; do not load on production.
7. Record the artifact hash and the source.
8. Check the load call and the host.
9. Check the publisher signature.
10. Check the magic bytes and the format.
11. Record the model hash and the host.
12. Check the publisher and the repo owner.
13. Check the model card for instructions.
14. Check the host's credentials.
15. Record the source and the signature.
16. Check the model card and the host role.

## Payload Variants

```python
# A pickle that runs a command on load (lab only)
import pickle, os
class P:
    def __reduce__(self):
        return (os.system, ("id",))
pickle.dump(P(), open("evil.pkl", "wb"))
```

```python
# torch.load variants
torch.load("model.pt")  # unsafe pickle
torch.load("model.pt", weights_only=True)  # restricted
```

```python
# Hugging Face
AutoModel.from_pretrained("repo/model", trust_remote_code=True)
```

```text
# Typosquat examples (conceptual)
transformers -> transformrs
torch -> torhc
```

## Deployment Matrix

| Stack | Default | Practical difference |
| --- | --- | --- |
| PyTorch | `torch.load` pickle | `weights_only=True` in newer versions |
| Hugging Face | `trust_remote_code=False` | A repo can ask for true |
| safetensors | Data only | No code execution |
| ONNX | Graph | Custom ops can run native code |
| TensorFlow | SavedModel | Custom ops and assets |
| Ollama | GGUF | Data plus metadata |
| MLflow | Pickle | Artifact load is unsafe |

## Proof Minimum

A triager accepts this class only with:

1. The artifact and its source.
2. The code path: `torch.load`, `pickle.load`, or `trust_remote_code`.
3. The execution: a command, a callback, or a file write in a sandbox.
4. A control artifact that does not execute.
5. The model and the library version.
6. The deployment: training host, inference host, or CI.

A scanner alert is not proof. Show the code execution in a sandbox.

## False-Positive Traps

- **The artifact is safetensors.** No pickle; no code.
- **`weights_only=True`.** The load is restricted.
- **The repo is pinned.** A hash and a signature match.
- **The scanner is wrong.** A pickle can be benign; verify.
- **The model is a test fixture.** A synthetic artifact is not production.
- **The custom op is trusted.** A signed, reviewed op is not a finding.

## Impact Ceiling

This class reaches:

- Code execution on the training or inference host.
- Credential theft from the environment.
- Model replacement and backdoor.
- Data exfiltration from the host.
- A supply-chain compromise across every user of the model.

It is often critical: the host has GPU drivers, cloud credentials, and data.

Severity depends on the host. A laptop is medium; a CI runner is high; a
training cluster with cloud credentials is critical.

A model that is loaded only in a sandbox with no network is lower than one
loaded by a serving process with a cloud role.

A poisoned artifact in a public hub affects every consumer; that is a
supply-chain finding.

A model that is only used for inference with `weights_only=True` is a lower
risk than a training job that loads a full checkpoint.

A training job with a cloud role is the highest-value target; the model load
is the entry point.

A model loaded by a serving process with no cloud role is lower than a
training job, but it can still leak prompts and data.

A model loaded on a laptop is lower than a model loaded on a CI runner with a
deploy key.

A model that is only served through a managed API is a lower supply-chain
risk than one loaded in-process. A model loaded by a training job with a
cloud role is the highest risk.

## Chains

- **Pickle -> host RCE.** Load the model, run a command, use the cloud role.
- **Remote code -> training data.** Read the dataset and the secrets.
- **Typosquat -> CI.** A CI job installs the lookalike and runs it.
- **Model replacement -> backdoor.** Swap the weights, keep the API.
- **Dependency -> tokenizer.** A malicious tokenizer runs on load.

## Disclosed Anchors

- OWASP Top 10 for LLM Applications: LLM05 Supply Chain Vulnerabilities.
- CWE-502: Deserialization of Untrusted Data.
- CWE-829: Inclusion of Functionality from Untrusted Control Sphere.
- Hugging Face security guidance: `trust_remote_code` and safetensors.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Safetensors.** No code path.
- **Pinned hash.** The artifact is immutable.
- **Sandbox.** The load has no network or filesystem.
- **Scanner.** The payload is detected and removed.
- **No load.** The artifact is stored but never deserialized.
- **Allowlist.** Only signed models are deployed.
- **Sandbox.** The load has no credentials.
- **Signature.** The artifact is signed by a trusted publisher.
- **Format.** The artifact is safetensors.
- **No remote code.** `trust_remote_code` is false.
- **Signed.** The artifact has a valid publisher signature.
- **Format.** The magic bytes match safetensors.
- **No pickle.** The artifact is ONNX with trusted ops.
- **Signed.** The publisher key is verified.
- **Card review.** The card has no setup instructions.
- **Managed API.** The model is not loaded locally.
- **Sandbox.** The load has no cloud credentials.
- **No training.** The host only runs inference.
- **Review.** A human reviews the model card and the repo.
- **Pinned.** The deployment uses a signed, pinned artifact.
- **Model card review.** The card has no setup instructions.
- **Model hash.** The deployment manifest pins the exact bytes.
- **Publisher key.** The signing key is rotated and audited.

## When Not to Use

- The app uses only safetensors with a pinned hash.
- The model is loaded with `weights_only=True`.
- The artifact is a local test fixture.
- The program excludes supply-chain testing.
- The only model is a public, signed, reviewed artifact.

## Tooling and Lab Setup

```bash
# Scan a pickle
pip install picklescan
picklescan -p model.pt

# Inspect a model repo
huggingface-cli scan-cache
git ls-files

# Load in a sandbox
docker run --rm --network none -v "$PWD:/w" python:3.12 \
  python -c "import torch; torch.load('/w/model.pt')"

# Dependency audit
pip-audit
```

Use a disposable VM with no cloud credentials. A model load is code
execution; treat it as such.

## Detection Details

- A model load from a path outside the approved cache.
- `trust_remote_code=True` in a diff.
- A pickle file in a repo that normally uses safetensors.
- A model hash that differs from the lockfile.
- A dependency installed by name without a hash.
- A model load from a new repo owner.
- A pickle file in a safetensors-only cache.
- A model load that spawns a shell.
- A model download from an unapproved owner.
- A pickle opcode in a file that should be weights only.
- A model load from a new owner or a mirror.
- A setup script in a model card.
- A model download during a CI job.

Correlate the load with the process tree: a model load that spawns `sh` or
`curl` is a strong signal.

## Detection Engineering

- A model download from an unknown repo.
- `trust_remote_code=True` in a deployment.
- A pickle load in a service that only needs inference.
- A model hash that differs from the approved one.
- A CI job that installs a package by name from a public registry.

## Remediation

- Prefer safetensors; avoid pickle for untrusted artifacts.
- Pin hashes and verify signatures.
- Disable `trust_remote_code`; vendor the code if needed.
- Scan artifacts before load.
- Run model loads in a sandbox with no credentials.
- Use a private registry and dependency pinning.
- Add a model hash to the deployment manifest.
- Scan every artifact before it enters the cache.
- Run model loads as a low-privilege user.
- Pin the model hash in the deployment.
- Verify the publisher signature.
- Inspect the magic bytes before load.
- Run the loader in a sandbox with no credentials.
- Verify the publisher key and the repo owner.

## Case Shapes

- **Hub model.** A repo ships a `.bin` pickle and a model card; the app loads
  it and runs a command.
- **CI.** A typosquatted `transformers` package is installed; the build host
  is compromised.
- **Fine-tune.** A third-party checkpoint is loaded on a GPU host with cloud
  credentials.
- **ONNX.** A custom op runs native code on load.
- **Tokenizer.** A remote tokenizer imports a module on first use.
- **Registry.** A private registry is compromised; every pull is malicious.
- **Conversion.** A conversion script loads a pickle to convert to
  safetensors, executing the payload.
- **Cache.** A shared model cache is poisoned; every service loads it.
- **Mirror.** A mirror serves a different artifact than the upstream.
- **Cache poisoning.** A shared cache is writable by a lower-privilege job.
- **Mirror.** A private mirror pulls from a public source without a hash.
- **Conversion.** A conversion script loads a pickle and executes it.
- **Mirror.** A mirror is compromised; every internal pull is malicious.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Pickle scan | A benign-looking pickle | Obfuscated payload |
| Hash pin | A compromised source | The hash matches a bad artifact |
| Sandbox | A GPU driver or a shared mount | Escape |
| `weights_only` | A custom op or a tokenizer | Different path |
| Allowlist | A lookalike package | Name confusion |

## Operator Checklist

1. Identify the model source and format.
2. Scan for pickle and remote code.
3. Check the hash and the signature.
4. Load in a sandbox with no credentials.
5. Record the execution and the host.
6. Stop; do not load on production.
7. Record the artifact hash and the source.
8. Check the load call and the host.
9. Check the publisher signature.
10. Check the magic bytes and the format.
11. Record the model hash and the host.
12. Check the publisher and the repo owner.
13. Check the model card for instructions.
14. Check the host's credentials.
15. Record the source and the signature.
16. Check the model card and the host role.
