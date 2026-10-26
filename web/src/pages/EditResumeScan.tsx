import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api, CreateScanInput, scopeToRescanInput } from "../api/client";
import ScanConfigForm from "../components/ScanConfigForm";

export default function EditResumeScan() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [initial, setInitial] = useState<CreateScanInput | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    api
      .getScan(id)
      .then((s) => {
        const parsed = scopeToRescanInput(s.scopeJson);
        if (!parsed) {
          setError(`Could not read ${s.targetDomain}'s stored configuration to edit.`);
          return;
        }
        setInitial(parsed);
      })
      .catch((e) => setError(String(e)));
  }, [id]);

  async function onSubmit(input: CreateScanInput) {
    if (!id) return;
    await api.resumeScan(id, input);
    navigate(`/scans/${id}`);
  }

  if (error) return <div className="error-box">{error}</div>;
  if (!initial) return <p className="muted">Loading...</p>;

  return (
    <div className="panel">
      <h2>Edit settings &amp; resume</h2>
      <p className="muted">
        This continues the SAME scan from wherever it stopped -- it does not create a new
        one. Anything you change here that only takes effect in a phase already finished
        (adding BOLA credentials, say) makes the scan resume from that earlier phase
        instead of exactly where it stopped, so the new setting actually gets used;
        anything left unchanged is skipped as already done, same as a plain Resume.
      </p>

      <ScanConfigForm initial={initial} submitLabel="Resume with these settings" submittingLabel="Resuming..." onSubmit={onSubmit} />
    </div>
  );
}
