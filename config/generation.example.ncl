# Export an operator-owned private copy and reference it with generation_file.
# Choose the provider's exact model identifier, including a lighter model later.
{
  worker = "/tmp/lookout/YOUR_RUN/target/release/lookout-generation-worker",
  artifact_directory = "/tmp/lookout/YOUR_RUN/generation-artifacts",
  artifact_pin = "REPLACE_WITH_BUILDER_DESCRIPTOR_PIN",
  endpoint = "https://YOUR-PROVIDER.example/v1/chat/completions",
  disclosure_endpoint = "https://YOUR-PROVIDER.example/v1/chat/completions",
  model = "YOUR_EXACT_MODEL_ID",
  api_key = "REPLACE_IN_PRIVATE_DEPLOYMENT_INPUT",
  max_tokens = 1000,
  reasoning_effort = null,
  host_timeout_ms = 25000,
  provider_timeout_ms = 20000,
  # Initial worker inspection only, 1..30000 ms; omitted means 4000 ms.
  worker_admission_timeout_ms = 4000,
}
