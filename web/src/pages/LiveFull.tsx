import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api/client";
import LivePane from "../components/LivePane";

// The scan's whole live pane on its own page (opened from the docked
// pane's "pane in new tab" button). The docked pane keeps running.
export default function LiveFull() {
  const { id = "" } = useParams();
  const [running, setRunning] = useState(true);
  useEffect(() => {
    let stop = false;
    const check = () =>
      api
        .getScan(id)
        .then((s) => {
          if (stop) return;
          setRunning(s.status === "running" || s.status === "pending");
          document.title = `bbtool Browser · ${s.targetDomain}`;
        })
        .catch(() => {});
    check();
    const t = window.setInterval(check, 5000);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, [id]);
  return <LivePane scanId={id} running={running} onWidthChange={() => {}} standalone />;
}
