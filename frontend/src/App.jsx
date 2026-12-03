import { useEffect, useState } from "react";

const EMPTY_FORM = {
  name: "",
  ip: "",
  port: "5005",
  machineNo: "1",
  password: "0",
};

function errorText(body, fallback) {
  if (!body) return fallback;
  if (typeof body.detail === "string") return body.detail;
  if (Array.isArray(body.detail)) {
    return body.detail.map((item) => item.msg).filter(Boolean).join(" ");
  }
  return fallback;
}

async function readError(response, fallback) {
  try {
    return errorText(await response.json(), fallback);
  } catch {
    return fallback;
  }
}

function filenameFrom(response) {
  const header = response.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(header);
  return match ? match[1] : "attendance.xlsx";
}

export default function App() {
  const [machines, setMachines] = useState([]);
  const [selectedId, setSelectedId] = useState("");
  const [form, setForm] = useState(EMPTY_FORM);
  const [status, setStatus] = useState({ kind: "idle", text: "" });
  const [loadingList, setLoadingList] = useState(true);
  const [saving, setSaving] = useState(false);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const response = await fetch("/api/machines");
        if (!response.ok) {
          throw new Error(await readError(response, "Could not load the machine list."));
        }
        const data = await response.json();
        if (cancelled) return;
        setMachines(data);
        setSelectedId((current) => current || data[0]?.id || "");
      } catch (error) {
        if (!cancelled) {
          setStatus({ kind: "error", text: error.message });
        }
      } finally {
        if (!cancelled) setLoadingList(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  function updateField(event) {
    const { name, value } = event.target;
    setForm((current) => ({ ...current, [name]: value }));
  }

  async function addMachine(event) {
    event.preventDefault();
    setSaving(true);
    setStatus({ kind: "idle", text: "" });
    try {
      const response = await fetch("/api/machines", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: form.name.trim(),
          ip: form.ip.trim(),
          port: Number(form.port || 5005),
          machine_no: Number(form.machineNo || 1),
          password: Number(form.password || 0),
        }),
      });
      if (!response.ok) {
        throw new Error(await readError(response, "Could not add that machine."));
      }
      const machine = await response.json();
      setMachines((current) => [...current, machine]);
      setSelectedId(machine.id);
      setForm(EMPTY_FORM);
      setStatus({ kind: "ok", text: `${machine.name} added at ${machine.ip}.` });
    } catch (error) {
      setStatus({ kind: "error", text: error.message });
    } finally {
      setSaving(false);
    }
  }

  async function removeMachine() {
    if (!selectedId) return;
    const machine = machines.find((item) => item.id === selectedId);
    setStatus({ kind: "idle", text: "" });
    try {
      const response = await fetch(`/api/machines/${selectedId}`, { method: "DELETE" });
      if (!response.ok && response.status !== 204) {
        throw new Error(await readError(response, "Could not remove that machine."));
      }
      const remaining = machines.filter((item) => item.id !== selectedId);
      setMachines(remaining);
      setSelectedId(remaining[0]?.id || "");
      setStatus({ kind: "ok", text: machine ? `${machine.name} removed.` : "Machine removed." });
    } catch (error) {
      setStatus({ kind: "error", text: error.message });
    }
  }

  async function downloadExcel() {
    if (!selectedId) return;
    const machine = machines.find((item) => item.id === selectedId);
    setDownloading(true);
    setStatus({
      kind: "busy",
      text: `Connecting to ${machine ? machine.ip : "the machine"} and reading attendance...`,
    });
    try {
      const response = await fetch(`/api/attendance/${selectedId}`, {
        signal: AbortSignal.timeout(300000),
      });
      if (!response.ok) {
        throw new Error(await readError(response, "The attendance download failed."));
      }
      const blob = await response.blob();
      const filename = filenameFrom(response);
      const count = response.headers.get("X-Record-Count");
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      const total = count === null ? "" : ` ${count} record${count === "1" ? "" : "s"}.`;
      setStatus({ kind: "ok", text: `Saved ${filename}.${total}` });
    } catch (error) {
      const timedOut = error.name === "TimeoutError" || error.name === "AbortError";
      setStatus({
        kind: "error",
        text: timedOut
          ? "The machine took too long to send its attendance log."
          : error.message,
      });
    } finally {
      setDownloading(false);
    }
  }

  const selected = machines.find((item) => item.id === selectedId);

  return (
    <main className="page">
      <header className="mast">
        <p className="eyebrow">Realand ZD2F</p>
        <h1>Attendance download</h1>
        <p className="lede">
          Choose a fingerprint machine, then download its stored punches as an Excel file.
        </p>
      </header>

      <section className="panel">
        <h2>Machine</h2>
        <label className="field" htmlFor="machine">
          Fingerprint machine
          <select
            id="machine"
            value={selectedId}
            onChange={(event) => setSelectedId(event.target.value)}
            disabled={loadingList || machines.length === 0}
          >
            {machines.length === 0 ? (
              <option value="">No machines yet</option>
            ) : (
              machines.map((machine) => (
                <option key={machine.id} value={machine.id}>
                  {machine.name} — {machine.ip}
                </option>
              ))
            )}
          </select>
        </label>
        {selected ? (
          <p className="meta">
            Port {selected.port} · machine no. {selected.machine_no}
            {selected.password ? " · password set" : ""}
          </p>
        ) : null}
        <div className="actions">
          <button type="button" onClick={downloadExcel} disabled={!selectedId || downloading}>
            {downloading ? "Downloading..." : "Download Excel"}
          </button>
          <button
            type="button"
            className="ghost"
            onClick={removeMachine}
            disabled={!selectedId || downloading}
          >
            Remove
          </button>
        </div>
      </section>

      <section className="panel">
        <h2>Add a machine</h2>
        <form onSubmit={addMachine}>
          <div className="grid">
            <label className="field">
              Name
              <input
                name="name"
                value={form.name}
                onChange={updateField}
                placeholder="Front gate"
                required
                maxLength={80}
              />
            </label>
            <label className="field">
              IP address
              <input
                name="ip"
                value={form.ip}
                onChange={updateField}
                placeholder="192.168.1.224"
                required
                inputMode="decimal"
              />
            </label>
            <label className="field">
              Port
              <input
                name="port"
                value={form.port}
                onChange={updateField}
                inputMode="numeric"
                required
              />
            </label>
            <label className="field">
              Machine no.
              <input
                name="machineNo"
                value={form.machineNo}
                onChange={updateField}
                inputMode="numeric"
                required
              />
            </label>
            <label className="field">
              Password
              <input
                name="password"
                value={form.password}
                onChange={updateField}
                inputMode="numeric"
                required
              />
            </label>
          </div>
          <button type="submit" disabled={saving}>
            {saving ? "Saving..." : "Add to list"}
          </button>
        </form>
      </section>

      {status.text ? <p className={`status ${status.kind}`}>{status.text}</p> : null}
    </main>
  );
}
