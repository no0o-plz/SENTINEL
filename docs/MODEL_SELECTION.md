# Local Model Selection

## Recommended starting point
Use `qwen2.5:3b` through Ollama for SENTINEL's initial local analysis experiments.

Why:
- Approximately 1.9 GB in the Ollama library, leaving more headroom on a 4 GB GTX 1650 than 4B models.
- Supports instruction following and structured JSON output.
- Fits the recommended 4K context with a bounded evidence packet on 4 GB VRAM.
- Keep prompts/evidence packets concise. Actual GPU offload and speed depend on laptop RAM, driver, and available VRAM.

Official model page: https://ollama.com/library/qwen2.5

## Embeddings
Use `nomic-embed-text` as a separate embedding model. It is not a chat model and cannot
generate investigation summaries. Its Ollama listing is approximately 274 MB and produces
768-dimensional embeddings, matching the default `KNOWLEDGE_EMBEDDING_DIM=768`.

Official model page: https://ollama.com/library/nomic-embed-text

## Commands (run on the Windows laptop where Ollama is installed)
```powershell
ollama pull qwen2.5:3b
ollama run qwen2.5:3b
```

For knowledge search:
```powershell
ollama pull nomic-embed-text
```

## Investigation generation
M5 uses the chat model through `OLLAMA_GENERATION_MODEL` (default `qwen2.5:3b`). Embeddings
remain on `OLLAMA_EMBEDDING_MODEL` (default `nomic-embed-text`). The generation request uses
`temperature=0`, an 8K context (`INVESTIGATION_NUM_CTX=8192`), a JSON schema, and a
1,200-token output budget (`INVESTIGATION_NUM_PREDICT=1200`). Case evidence, findings, and
retrieved knowledge are packed into a bounded untrusted-data block.

The model must return the structured report fields: summary, observed facts, interpretations,
hypotheses, evidence references, possible techniques, recommendations, unknowns, and
knowledge references. The backend rejects unknown fields, fabricated identifiers, malformed
JSON, oversized output, and references outside the packet. Reports are advisory; the model
never decides deterministic facts or performs actions.

Tune `INVESTIGATION_MAX_PACKET_CHARS`, `INVESTIGATION_MAX_EVENTS`,
`INVESTIGATION_MAX_FINDINGS`, `INVESTIGATION_MAX_KNOWLEDGE_CHUNKS`,
`INVESTIGATION_MAX_FIELD_CHARS`, `INVESTIGATION_NUM_CTX`, and
`INVESTIGATION_NUM_PREDICT` for the available context window and hardware.

## Hardware guidance
The GTX 1650 has 4 GB VRAM. Do not assume the whole model and a large context will fit entirely in VRAM. Start with an 8K context (`INVESTIGATION_NUM_CTX=8192`), monitor GPU memory, and allow CPU/RAM offload if Ollama uses it. A 4K context can truncate structured reports when the packet approaches its size limit. Structured reports can take several minutes on this hardware, so the default generation timeout is 600 seconds. If performance or memory use is poor, try a smaller model such as `qwen2.5:1.5b`, or run inference on CPU if the laptop has sufficient system RAM. Avoid 8B+ models as the first choice on this GPU.

## OpenCode vs SENTINEL
These are separate workloads:
- OpenCode uses a model to help write and modify the software.
- SENTINEL uses a model later to analyze bounded security evidence.
A small local model may be adequate for early experiments but can be less reliable at complex coding tasks. Do not let the model autonomously modify the lab or execute commands without review.

## Milestone sequencing
M1–M4 established read-only Wazuh access, canonical evidence persistence, deterministic
correlation, and versioned knowledge retrieval. M5 adds advisory generation on top of those
validated inputs. M5 does not add frontend access control or automated response actions.
