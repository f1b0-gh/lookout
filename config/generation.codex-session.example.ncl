# Export an operator-owned private copy and reference it with generation_file.
# Codex manages its existing ChatGPT login; this file contains no API key.
{
  worker = "/tmp/lookout/YOUR_RUN/target/release/lookout-generation-worker",
  artifact_directory = "/tmp/lookout/YOUR_RUN/generation-artifacts",
  artifact_pin = "REPLACE_WITH_BUILDER_DESCRIPTOR_PIN",
  disclosure_endpoint = "https://chatgpt.com",
  model = "gpt-6.2-astra",
  reasoning_effort = "low",
  host_timeout_ms = 25000,
  provider_timeout_ms = 20000,
  # Initial worker inspection only, 1..30000 ms; omitted means 4000 ms.
  worker_admission_timeout_ms = 4000,
  codex_session = {
    # Resolve the installed executable once; symlinks are not admitted.
    executable = "/home/YOUR_USER/.codex/packages/standalone/releases/YOUR_VERSION/bin/codex",
    home = "/home/YOUR_USER/.codex",
    work_directory = "/tmp/lookout/YOUR_RUN/empty-generation-directory",
  },
}
