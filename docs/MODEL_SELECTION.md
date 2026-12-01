# Local Model Selection

## Recommended starting point
Use `qwen3:4b` through Ollama for SENTINEL's initial local analysis experiments.

Why:
- Available as a 4B model in Ollama.
- Listed at approximately 2.5 GB in the Ollama library, which is a more realistic starting point for a 4 GB GTX 1650 than 7B/8B models.
- Supports instruction following and tool-oriented workflows.
- Keep prompts/evidence packets concise and use a 4K context initially. Actual GPU offload and speed depend on laptop RAM, driver, and available VRAM.

Official model page: https://ollama.com/library/qwen3

## Embeddings (for a later RAG milestone)
Use `nomic-embed-text` as a separate embedding model. It is not a chat model and cannot generate investigation summaries. Its Ollama listing is approximately 274 MB.

Official model page: https://ollama.com/library/nomic-embed-text

## Commands (run on the Windows laptop where Ollama is installed)
```powershell
ollama pull qwen3:4b
ollama run qwen3:4b
```

For the later RAG milestone:
```powershell
ollama pull nomic-embed-text
```

## Hardware guidance
The GTX 1650 has 4 GB VRAM. Do not assume the whole model and a large context will fit entirely in VRAM. Start with a 4K context, monitor GPU memory, and allow CPU/RAM offload if Ollama uses it. If performance or memory use is poor, try a smaller model such as `qwen3:1.7b`, or run inference on CPU if the laptop has sufficient system RAM. Avoid 8B+ models as the first choice on this GPU.

## OpenCode vs SENTINEL
These are separate workloads:
- OpenCode uses a model to help write and modify the software.
- SENTINEL uses a model later to analyze bounded security evidence.
A small local model may be adequate for early experiments but can be less reliable at complex coding tasks. Do not let the model autonomously modify the lab or execute commands without review.

## Milestone sequencing
Do not configure or call Ollama in Milestone 1. First prove that FastAPI can read Wazuh agents, alerts, and a bounded sample of Sysmon archive events. Add Ollama integration in the AI milestone after evidence ingestion and validation are working.
