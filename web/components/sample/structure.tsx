import { formatBytes, hex } from "@/lib/format";
import type { PE } from "@/lib/types";

export function Structure({ pe }: { pe: PE }) {
  const libraries = Map.groupBy(pe.imports, (i) => i.dll);
  const step = pe.size / Math.max(pe.entropy_map.length, 1);
  return (
    <>
      <h2 className="mb-2">Entropy across the file</h2>
      <div
        className="panel entropy"
        role="img"
        aria-label={`Entropy by file offset; ${pe.entropy} overall, out of 8`}
      >
        {pe.entropy_map.map((value, i) => (
          <i
            key={i}
            data-hot={value >= 7}
            title={`offset ${hex(Math.round(i * step))}: ${value}`}
            style={{ height: `${Math.max(value / 8, 0.02) * 100}%`, animationDelay: `${i * 2}ms` }}
          />
        ))}
      </div>
      <p className="text-muted mt-1 text-[0.8125rem]">
        Overall {pe.entropy} of 8. Blocks at 7 or higher are marked; they are usually compressed or
        encrypted.
      </p>

      <h2 className="group-title">Sections</h2>
      <table className="matrix">
        <thead>
          <tr>
            <th>Name</th>
            <th>Address</th>
            <th>Permissions</th>
            <th>Virtual size</th>
            <th>Raw size</th>
            <th>Entropy</th>
          </tr>
        </thead>
        <tbody>
          {pe.sections.map((s) => (
            <tr key={s.address}>
              <td className="mono">{s.name}</td>
              <td data-label="Address" className="mono">
                {hex(s.address)}
              </td>
              <td
                data-label="Permissions"
                className={`mono ${s.permissions.endsWith("wx") ? "miss" : ""}`}
              >
                {s.permissions}
              </td>
              <td data-label="Virtual size">{formatBytes(s.virtual_size)}</td>
              <td data-label="Raw size">{formatBytes(s.raw_size)}</td>
              <td data-label="Entropy" className={s.entropy >= 7 ? "miss" : ""}>
                {s.entropy}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2 className="group-title">Imports</h2>
      <ul className="ledger">
        {[...libraries].map(([dll, imports]) => (
          <li key={dll}>
            <details className="fold">
              <summary>
                <span className="mono font-medium">{dll}</span>
                <span className="text-muted text-[0.8125rem]">{imports.length} functions</span>
                <span className="chevron" aria-hidden="true">
                  ›
                </span>
              </summary>
              <ul className="grid gap-x-6 pt-3 sm:grid-cols-2 lg:grid-cols-3">
                {imports.map((i) => (
                  <li key={i.address} className="mono truncate" title={`IAT ${hex(i.address)}`}>
                    {i.name}
                    {i.delayed && <span className="text-muted"> (delayed)</span>}
                  </li>
                ))}
              </ul>
            </details>
          </li>
        ))}
      </ul>

      {pe.exports.length > 0 && (
        <>
          <h2 className="group-title">Exports</h2>
          <ul className="mt-3 grid gap-x-6 sm:grid-cols-2 lg:grid-cols-3">
            {pe.exports.map((e) => (
              <li key={e.ordinal} className="mono truncate" title={hex(e.address)}>
                {e.name}
              </li>
            ))}
          </ul>
        </>
      )}

      {pe.resources.length > 0 && (
        <>
          <h2 className="group-title">Resources</h2>
          <table className="matrix">
            <thead>
              <tr>
                <th>Type and name</th>
                <th>File offset</th>
                <th>Size</th>
                <th>Entropy</th>
                <th>Content</th>
              </tr>
            </thead>
            <tbody>
              {pe.resources.map((r, i) => (
                <tr key={i}>
                  <td className="mono">
                    {r.type}/{r.name}
                  </td>
                  <td data-label="Offset" className="mono">
                    {hex(r.offset)}
                  </td>
                  <td data-label="Size">{formatBytes(r.size)}</td>
                  <td data-label="Entropy">{r.entropy}</td>
                  <td data-label="Content">{r.magic || "data"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h2 className="group-title">Mitigations and headers</h2>
      <div className="mt-3 grid gap-8 sm:grid-cols-2">
        <dl className="grid content-start gap-1">
          {Object.entries(pe.mitigations).map(([name, on]) => (
            <div key={name} className="flex justify-between gap-4">
              <dt>{name}</dt>
              <dd className={on ? "text-muted" : "miss"}>{on ? "On" : "Off"}</dd>
            </div>
          ))}
          <div className="flex justify-between gap-4">
            <dt>TLS callbacks</dt>
            <dd className="mono">
              {pe.tls_callbacks.length ? pe.tls_callbacks.map(hex).join(", ") : "none"}
            </dd>
          </div>
        </dl>
        <dl className="grid content-start gap-1">
          {Object.entries({ ...pe.dos, ...pe.nt }).map(([name, value]) => (
            <div key={name} className="flex justify-between gap-4">
              <dt className="mono">{name}</dt>
              <dd className="mono">{hex(value)}</dd>
            </div>
          ))}
        </dl>
      </div>
    </>
  );
}
