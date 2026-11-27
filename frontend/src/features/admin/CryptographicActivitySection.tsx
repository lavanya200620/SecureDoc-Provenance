import { useCallback, useEffect, useState } from "react";
import { adminApi, ApiError } from "../../services/api";
import type { CryptographicActivityItem } from "../../types/domain";

export function CryptographicActivitySection() {
  const [items, setItems] = useState<CryptographicActivityItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const rows = await adminApi.listCryptographicActivity(50);
      setItems(rows);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load cryptographic activity.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <section className="card span-full">
      <div className="section-head">
        <div>
          <h3>Cryptographic Activity (Recipient-Signed Decryption Receipts)</h3>
          <p className="muted">
            Cryptographic evidence signed by registered recipient device Ed25519 keys. Separated
            from server operational audit logs.
          </p>
        </div>
        <button type="button" className="btn secondary" onClick={() => void load()}>
          Refresh Receipts
        </button>
      </div>

      {error && <div className="alert error">{error}</div>}

      {loading ? (
        <p className="muted">Loading cryptographic receipts...</p>
      ) : items.length === 0 ? (
        <p className="muted">No recipient-signed decryption receipts recorded yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Recipient</th>
                <th>Device</th>
                <th>Document</th>
                <th>Event / Seq</th>
                <th>Signature</th>
                <th>Event Timestamp</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id}>
                  <td>
                    <div>{item.recipient_name}</div>
                    <code>{item.recipient_code}</code>
                  </td>
                  <td>
                    <div>
                      {item.device_name} ({item.device_platform})
                    </div>
                    <span className="muted">{item.device_identifier}</span>
                  </td>
                  <td>
                    <div>{item.document_title}</div>
                    <code>{item.document_code}</code>
                  </td>
                  <td>
                    <div>{item.decryption_result}</div>
                    <span className="muted">Seq #{item.device_sequence_no}</span>
                  </td>
                  <td>
                    <span
                      className={`status-tag ${
                        item.signature_verified ? "verified" : "tampered"
                      }`}
                    >
                      {item.signature_verified ? "ED25519 VALID" : "INVALID"}
                    </span>
                  </td>
                  <td>{new Date(item.event_timestamp).toLocaleString()}</td>
                  <td>
                    <span
                      className={`status-tag ${
                        item.verification_status === "VERIFIED" ? "verified" : "tampered"
                      }`}
                    >
                      {item.verification_status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
