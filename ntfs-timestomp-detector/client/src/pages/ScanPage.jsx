import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { AlertCircle, ArrowLeft, RefreshCw } from "lucide-react";
import { getScan } from "../api/scansApi";
import ScanStepper from "../components/ScanStepper";
import ResultsPage from "./ResultsPage";

const POLL_INTERVAL_MS = 1200;
const MAX_CONSECUTIVE_ERRORS = 3;

export default function ScanPage() {
  const { jobId } = useParams();
  const navigate = useNavigate();

  const [scan, setScan] = useState(null);
  const [loadError, setLoadError] = useState("");
  const [retryCount, setRetryCount] = useState(0);
  const [pollEpoch, setPollEpoch] = useState(0);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  // Elapsed-seconds counter while scan is active
  useEffect(() => {
    setElapsedSeconds(0);
  }, [jobId]);

  useEffect(() => {
    if (scan?.status === "completed" || scan?.status === "failed" || loadError) {
      return undefined;
    }
    const timer = setInterval(() => {
      setElapsedSeconds((prev) => prev + 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [scan?.status, loadError]);

  // Poll GET /api/scans/:jobId every 1200 ms with up to 3 consecutive retries on network errors
  useEffect(() => {
    let active = true;
    let intervalId = null;
    let consecutiveFailures = 0;

    const stopPolling = () => {
      if (intervalId) {
        clearInterval(intervalId);
        intervalId = null;
      }
    };

    const fetchStatus = async () => {
      try {
        const data = await getScan(jobId);
        if (!active) return;
        consecutiveFailures = 0;
        setRetryCount(0);
        setLoadError("");
        setScan(data);

        if (data.status === "completed" || data.status === "failed") {
          stopPolling();
        }
      } catch (err) {
        if (!active) return;
        consecutiveFailures += 1;
        setRetryCount(consecutiveFailures);

        // Immediately surface permanent 400/404 responses; retry transient network/5xx errors
        const msg = err.message || "Unable to load scan status.";
        const isPermanent = /not found|invalid jobid/i.test(msg);
        if (isPermanent || consecutiveFailures >= MAX_CONSECUTIVE_ERRORS) {
          setLoadError(msg);
          stopPolling();
        }
      }
    };

    fetchStatus();
    intervalId = setInterval(fetchStatus, POLL_INTERVAL_MS);

    return () => {
      active = false;
      stopPolling();
    };
  }, [jobId, pollEpoch]);

  const handleBack = () => navigate("/");
  const handleRetry = () => {
    setLoadError("");
    setRetryCount(0);
    setPollEpoch((n) => n + 1);
  };

  if (loadError) {
    return (
      <div className="flex flex-1 items-center justify-center px-4 py-12">
        <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8">
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-700"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{loadError}</span>
          </div>
          <div className="mt-5 flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={handleRetry}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2"
            >
              <RefreshCw className="h-4 w-4" />
              Retry
            </button>
            <button
              type="button"
              onClick={handleBack}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-4 py-2.5 text-sm font-medium text-slate-700 hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2"
            >
              <ArrowLeft className="h-4 w-4" />
              Back to Upload
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (scan?.status === "completed") {
    return <ResultsPage scan={scan} />;
  }

  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-3 px-4 py-12">
      <ScanStepper
        scan={scan || { jobId, status: "queued", progress: 0 }}
        elapsedSeconds={elapsedSeconds}
        onBack={handleBack}
      />
      {retryCount > 0 && (
        <p role="status" className="text-xs font-medium text-amber-700">
          Connection hiccup — retrying ({retryCount}/{MAX_CONSECUTIVE_ERRORS})…
        </p>
      )}
    </div>
  );
}

