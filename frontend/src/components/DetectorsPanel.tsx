import { useEffect, useState } from "react";
import {
  addBrand,
  deleteBrand,
  fetchBrands,
  fetchDetectors,
  reloadDetectors,
  toggleDetector,
} from "../api";
import type { DetectorInfo, ProtectedBrandItem } from "../types";

export function DetectorsPanel() {
  const [detectors, setDetectors] = useState<DetectorInfo[]>([]);
  const [brands, setBrands] = useState<ProtectedBrandItem[]>([]);
  const [brandDomain, setBrandDomain] = useState<string>("");
  const [brandLabel, setBrandLabel] = useState<string>("");

  const load = () => {
    fetchDetectors()
      .then(setDetectors)
      .catch(() => setDetectors([]));
    fetchBrands()
      .then(setBrands)
      .catch(() => setBrands([]));
  };

  useEffect(() => {
    load();
  }, []);

  const handleToggle = async (det: DetectorInfo) => {
    await toggleDetector(det.id, !det.enabled);
    load();
  };

  const handleReload = async () => {
    await reloadDetectors();
    load();
  };

  const handleAddBrand = async () => {
    if (!brandDomain.trim()) return;
    await addBrand(brandDomain.trim(), brandLabel.trim());
    setBrandDomain("");
    setBrandLabel("");
    load();
  };

  const handleDeleteBrand = async (id: number) => {
    await deleteBrand(id);
    load();
  };

  return (
    <section aria-label="Detectors and protected brands">
      <div className="card">
        <div className="toolbar">
          <h2 style={{ margin: 0, fontSize: "1.1rem" }}>Detectors ({detectors.length})</h2>
          <button type="button" className="btn btn-primary" onClick={handleReload}>
            Reload YAML Config
          </button>
        </div>

        <table className="table">
          <thead>
            <tr>
              <th>Detector</th>
              <th>MITRE</th>
              <th>Model/Status</th>
              <th>Enabled</th>
            </tr>
          </thead>
          <tbody>
            {detectors.map((det) => (
              <tr key={det.id}>
                <td>
                  <strong>{det.name}</strong>
                  <div className="muted">{det.description}</div>
                </td>
                <td>{det.mitre_technique ?? "—"}</td>
                <td>
                  <span className={`badge ${det.status === "ready" ? "badge-ok" : "badge-error"}`}>
                    {det.status}
                  </span>
                </td>
                <td>
                  <button type="button" className="btn" onClick={() => handleToggle(det)}>
                    {det.enabled ? "Disable" : "Enable"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0, fontSize: "1.1rem" }}>Protected Brands (Typosquat/Homograph)</h2>
        <div className="toolbar">
          <input
            aria-label="Protected brand domain"
            className="input"
            placeholder="e.g. paypal.com"
            value={brandDomain}
            onChange={(e) => setBrandDomain(e.target.value)}
          />
          <input
            aria-label="Protected brand label"
            className="input"
            placeholder="Label (optional)"
            value={brandLabel}
            onChange={(e) => setBrandLabel(e.target.value)}
          />
          <button type="button" className="btn btn-primary" onClick={handleAddBrand}>
            Add Brand
          </button>
        </div>
        {brands.length === 0 ? (
          <p className="muted">No protected brands configured.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Label</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {brands.map((b) => (
                <tr key={b.id}>
                  <td>{b.domain}</td>
                  <td>{b.label ?? "—"}</td>
                  <td>
                    <button type="button" className="btn" onClick={() => handleDeleteBrand(b.id)}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
