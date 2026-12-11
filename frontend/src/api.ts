// Minimal client for the M0 endpoints. Replace the hand-written types with the generated ones
// (`npm run gen:api`) once the OpenAPI file stabilizes; API_SPEC names OpenAPI as the source of truth.

export type Me = {
  id: string;
  organizationId: string;
  username: string;
  clearance: "PUBLIC" | "INTERNAL" | "RESTRICTED";
  roles: string[];
  separationOfDuties: boolean;
};

export type Artifact = {
  id: string;
  artifactType: string;
  sha256: string;
  originalFileName: string;
  sizeBytes: number;
  classification: string;
  lineageStatus: string;
  ingestedAt: string;
  jobIds: string[];
};

export type UploadResult = { artifact: Artifact; jobId: string | null; created: boolean };

export type Job = {
  id: string;
  jobType: string;
  state: "QUEUED" | "RUNNING" | "SUCCEEDED" | "PARTIAL" | "FAILED" | "CANCELLED";
  attempts: number;
  maxAttempts: number;
  lastErrorCode: string | null;
  lastError: string | null;
  resultSummary: unknown;
  finishedAt: string | null;
};

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

function csrfToken(): string | undefined {
  return document.cookie
    .split("; ")
    .find((c) => c.startsWith("XSRF-TOKEN="))
    ?.split("=")[1];
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = csrfToken();
  if (token && init.method && init.method !== "GET") headers.set("X-XSRF-TOKEN", decodeURIComponent(token));
  const response = await fetch(path, { ...init, headers, credentials: "same-origin" });
  if (!response.ok) {
    let code = "HTTP_" + response.status;
    let detail = response.statusText;
    try {
      const problem = await response.json();
      code = problem.code ?? code;
      detail = problem.detail ?? detail;
    } catch {
      /* not a problem-details body */
    }
    throw new ApiError(response.status, code, detail);
  }
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

export const api = {
  async login(username: string, password: string): Promise<Me> {
    await request("/api/v1/auth/csrf"); // issues the XSRF-TOKEN cookie
    return request<Me>("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
  },
  logout: () => request<void>("/api/v1/auth/logout", { method: "POST" }),
  me: () => request<Me>("/api/v1/me"),
  upload(file: File, classification: string): Promise<UploadResult> {
    const form = new FormData();
    form.append("file", file);
    form.append("artifactType", "ATTACHMENT");
    form.append("classification", classification);
    return request<UploadResult>("/api/v1/artifacts", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: form,
    });
  },
  job: (id: string) => request<Job>(`/api/v1/jobs/${id}`),
};
