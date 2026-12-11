import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError, type Job, type Me, type UploadResult } from "./api";

const FINISHED = new Set(["SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED"]);
const LEVELS = ["PUBLIC", "INTERNAL", "RESTRICTED"] as const;

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    api.me().then(setMe).catch(() => setMe(null)).finally(() => setChecked(true));
  }, []);

  if (!checked) return null;
  return (
    <main style={{ fontFamily: "system-ui, sans-serif", maxWidth: 720, margin: "2rem auto", padding: "0 1rem" }}>
      <h1>MedSecure</h1>
      {me ? <Workspace me={me} onLogout={() => api.logout().finally(() => setMe(null))} /> : <Login onLogin={setMe} />}
    </main>
  );
}

function Login({ onLogin }: { onLogin: (me: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      onLogin(await api.login(username, password));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed");
    }
  }

  return (
    <form onSubmit={submit} style={{ display: "grid", gap: "0.5rem", maxWidth: 320 }}>
      <label>
        Username <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
      </label>
      <label>
        Password{" "}
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </label>
      <button type="submit">Sign in</button>
      {error && <p role="alert">{error}</p>}
    </form>
  );
}

function Workspace({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [classification, setClassification] = useState("INTERNAL");
  const [upload, setUpload] = useState<UploadResult | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Poll the job until it finishes.
  useEffect(() => {
    if (!upload?.jobId) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const current = await api.job(upload.jobId!);
        if (cancelled) return;
        setJob(current);
        if (!FINISHED.has(current.state)) setTimeout(poll, 1500);
      } catch (err) {
        if (!cancelled) setError(err instanceof ApiError ? err.message : "Could not load the job");
      }
    };
    poll();
    return () => {
      cancelled = true;
    };
  }, [upload?.jobId]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!file) return;
    setError(null);
    setJob(null);
    try {
      setUpload(await api.upload(file, classification));
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}: ${err.message}` : "Upload failed");
    }
  }

  const allowed = LEVELS.slice(0, LEVELS.indexOf(me.clearance) + 1);

  return (
    <>
      <p>
        Signed in as <strong>{me.username}</strong> ({me.roles.join(", ")}; clearance {me.clearance}){" "}
        <button onClick={onLogout}>Sign out</button>
      </p>

      <h2>Upload an artifact</h2>
      <form onSubmit={submit} style={{ display: "grid", gap: "0.5rem", maxWidth: 420 }}>
        <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
        <label>
          Classification{" "}
          <select value={classification} onChange={(e) => setClassification(e.target.value)}>
            {allowed.map((level) => (
              <option key={level}>{level}</option>
            ))}
          </select>
        </label>
        <button type="submit" disabled={!file}>
          Upload
        </button>
      </form>
      {error && <p role="alert">{error}</p>}

      {upload && (
        <section>
          <h2>Artifact</h2>
          <dl>
            <dt>File</dt>
            <dd>{upload.artifact.originalFileName} ({upload.artifact.sizeBytes} bytes)</dd>
            <dt>SHA-256</dt>
            <dd><code>{upload.artifact.sha256}</code></dd>
            <dt>Classification</dt>
            <dd>{upload.artifact.classification}</dd>
          </dl>
          <h3>Verification job</h3>
          {job ? (
            <p>
              {job.state} (attempt {job.attempts} of {job.maxAttempts})
              {job.lastErrorCode && ` — ${job.lastErrorCode}: ${job.lastError ?? ""}`}
            </p>
          ) : (
            <p>Waiting for the worker…</p>
          )}
        </section>
      )}
    </>
  );
}
