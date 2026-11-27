import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [cloudflareTest({
    wrangler: { configPath: "./wrangler.relay.toml" },
    // Exercise the dormant application transport in its dedicated regression suite.
    miniflare: { bindings: { RELAY_APPLICATION_ENABLED: "true" } },
  })],
});
