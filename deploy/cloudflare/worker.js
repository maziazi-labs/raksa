// Proxies the public demo to its Cloudflare Container and starts it on demand.
//
// One Durable Object named "demo" owns the container, so every visitor shares
// the same API process and its in-memory rate-limit counters. The container can
// reach the Internet for the LLM provider and Daytona, never the reverse.

import { DurableObject } from "cloudflare:workers";

const PORT = 8080;
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000;
const READY_TTL_MS = 5 * 1000;
const STARTUP_ATTEMPTS = 150;
const STARTUP_RETRY_MS = 200;
const READY_TIMEOUT_MS = 2000;

const CONTAINER_ENV = [
  "DAYTONA_API_KEY",
  "RAKSA_LLM_API_KEY",
  "RAKSA_LLM_BASE_URL",
  "RAKSA_LLM_MODEL",
  "RAKSA_FALLBACK_MODEL",
  "RAKSA_PUBLIC_DEMO",
  "RAKSA_LEDGER_EPHEMERAL",
];

export class RaksaContainer extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    if (ctx.container?.running) {
      // The Durable Object can restart while its container keeps running.
      void ctx.blockConcurrencyWhile(() =>
        ctx.container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS),
      );
    }
  }

  async fetch(request) {
    const container = this.ctx.container;
    if (!container) {
      return new Response("container is not configured", { status: 503 });
    }
    if (!container.running) {
      this.readyUntil = 0;
    }
    if (Date.now() >= (this.readyUntil ?? 0)) {
      this.starting ??= this.startAndWaitForHealth(container)
        .then(() => {
          this.readyUntil = Date.now() + READY_TTL_MS;
        })
        .finally(() => {
          this.starting = undefined;
        });
      try {
        await this.starting;
      } catch (error) {
        console.error("demo container did not start", error);
        return new Response("the demo container is not ready", { status: 503 });
      }
    }

    const url = new URL(request.url);
    url.protocol = "http:";
    url.host = "container";
    const forwarded = new Request(url, request);
    forwarded.headers.delete("host");
    const clientIp = request.headers.get("cf-connecting-ip");
    if (clientIp) {
      // Overwrite the header so a visitor cannot pick its own rate-limit bucket.
      forwarded.headers.set("x-forwarded-for", clientIp);
    }
    try {
      const response = await container.getTcpPort(PORT).fetch(forwarded);
      if (response.status >= 500) {
        this.readyUntil = 0;
      }
      return response;
    } catch (error) {
      // The API process can die while the container itself is still running.
      this.readyUntil = 0;
      console.error("demo container forward failed", error);
      return new Response("the demo container is not ready", { status: 503 });
    }
  }

  async startAndWaitForHealth(container) {
    if (!container.running) {
      container.start({
        image: container.images.base,
        instance: "basic",
        enableInternet: true,
        env: containerEnv(this.env),
      });
    }
    await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);

    const port = container.getTcpPort(PORT);
    let lastError;
    for (let attempt = 0; attempt < STARTUP_ATTEMPTS; attempt++) {
      try {
        const response = await port.fetch("http://container/api/v1/health", {
          signal: AbortSignal.timeout(READY_TIMEOUT_MS),
        });
        await response.body?.cancel();
        if (response.ok) return;
      } catch (error) {
        lastError = error;
      }
      await scheduler.wait(STARTUP_RETRY_MS);
    }
    try {
      // A running container whose API process died must restart, not stay stuck.
      await container.destroy("health check failed");
    } catch {
      // The container may already be stopped.
    }
    throw new Error("container did not become ready", { cause: lastError });
  }
}

function containerEnv(env) {
  const values = {};
  for (const name of CONTAINER_ENV) {
    const value = env[name];
    if (typeof value === "string" && value !== "") {
      values[name] = value;
    }
  }
  return values;
}

export default {
  fetch(request, env) {
    return env.RAKSA_CONTAINER.getByName("demo").fetch(request);
  },
};
