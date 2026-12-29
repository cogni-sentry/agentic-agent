import http from "node:http";

const resetHost = "127.0.0.1";
const resetPort = Number(process.env.MOCK_GUARD_PORT || 18091);
const resetAttempts = 3;
const resetTimeoutMs = 5_000;

class MockGuardHttpError extends Error {
  constructor(statusCode: number | undefined) {
    super(`mock Guard reset returned HTTP ${statusCode || "unknown"}`);
    this.name = "MockGuardHttpError";
  }
}

function resetOnce(): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = http.request({
      host: resetHost,
      port: resetPort,
      path: "/__test/reset",
      method: "POST",
      agent: false,
      timeout: resetTimeoutMs,
      headers: {
        Connection: "close",
        "Content-Length": "0",
      },
    }, response => {
      response.resume();
      response.once("end", () => {
        if (response.statusCode === 200) {
          resolve();
        } else {
          reject(new MockGuardHttpError(response.statusCode));
        }
      });
      response.once("error", reject);
    });
    request.once("timeout", () => {
      request.destroy(new Error(`mock Guard reset timed out after ${resetTimeoutMs}ms`));
    });
    request.once("error", reject);
    request.end();
  });
}

// Reset is an idempotent test-infrastructure operation, not a product
// assertion. Use an isolated loopback socket and retry only transport
// failures; real HTTP/status failures still fail immediately.
export async function resetMockGuard(): Promise<void> {
  let lastError: unknown;
  for (let attempt = 1; attempt <= resetAttempts; attempt += 1) {
    try {
      await resetOnce();
      return;
    } catch (error) {
      if (error instanceof MockGuardHttpError) throw error;
      lastError = error;
      if (attempt < resetAttempts) {
        await new Promise(resolve => setTimeout(resolve, attempt * 150));
      }
    }
  }
  throw lastError instanceof Error
    ? lastError
    : new Error("mock Guard reset failed");
}
