import { useNavigate } from "react-router-dom";
import { api, CreateScanInput } from "../api/client";
import ScanConfigForm from "../components/ScanConfigForm";

export default function NewScan() {
  const navigate = useNavigate();

  async function onSubmit(input: CreateScanInput) {
    const result = await api.createScan(input);
    if ("id" in result) {
      navigate(`/scans/${result.id}`);
      return;
    }
    // A bare IP target: one scan was launched per domain bbtool found
    // actually hosted there (see CreateScanResult's own doc comment).
    // There's no single scan to jump to, and a discovered domain that
    // already had a scan running is reported here, not silently
    // dropped -- surfaced once, up front, before landing on History
    // where every scan that DID start is listed.
    const started = result.scans.filter((s) => s.id);
    const failed = result.scans.filter((s) => !s.id);
    const lines = [
      `Reverse-IP scan of ${result.sourceIP} found ${result.scans.length} domain(s).`,
      `${started.length} scan(s) started: ${started.map((s) => s.domain).join(", ") || "none"}.`,
    ];
    if (failed.length > 0) {
      lines.push(
        `${failed.length} domain(s) could not be scanned: ${failed
          .map((s) => `${s.domain} (${s.error})`)
          .join("; ")}.`,
      );
    }
    window.alert(lines.join("\n\n"));
    navigate("/history");
  }

  return (
    <div className="panel">
      <h2>New scan</h2>
      <p className="muted">
        Runs subdomain discovery, live-host probing, web enumeration, Google dorking (if
        configured server-side), a check for known-vulnerable JS libraries (Retire.js-style)
        on every script found while crawling, and a nuclei vulnerability scan against the
        target and its subdomains. The vulnerability scan sends real (non-destructive)
        payload-based tests for injection-class bugs (SQLi, XSS, SSTI, SSRF, etc.) and
        drives a headless browser for DOM-based checks, on top of its signature/CVE
        templates. This all means materially more requests and longer scans than a purely
        passive check, so confirm your target's rules of engagement permit it. Only hosts
        matching the target domain or the allow patterns below will ever be contacted.
        A WPScan pass against any WordPress-fingerprinted host is available below as its
        own opt-in checkbox -- its "aggressive" plugin detection fires a large burst of
        requests per WordPress host, on top of everything above.
      </p>

      <ScanConfigForm submitLabel="Start scan" submittingLabel="Starting..." onSubmit={onSubmit} />
    </div>
  );
}
