import { useCallback, useEffect, useRef, useState } from "react";
import { guardErrorMessage, guardRequest } from "./api";
import type { Snapshot } from "./types";

type GuardState = {
  snapshot: Snapshot | null;
  loading: boolean;
  error: string;
  lastUpdated: Date | null;
  refresh: () => Promise<void>;
};

export function useGuard(): GuardState {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const mounted = useRef(true);
  const inFlight = useRef(false);

  const refresh = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const next = await guardRequest<Snapshot>("/api/snapshot");
      if (!mounted.current) return;
      setSnapshot(next);
      setError("");
      setLastUpdated(new Date());
    } catch (cause) {
      if (!mounted.current) return;
      setError(guardErrorMessage(cause));
    } finally {
      inFlight.current = false;
      if (mounted.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    mounted.current = true;
    void refresh();
    let timer = window.setInterval(() => void refresh(), 5000);
    const handleVisibility = () => {
      window.clearInterval(timer);
      const delay = document.visibilityState === "hidden" ? 30000 : 5000;
      if (document.visibilityState === "visible") void refresh();
      timer = window.setInterval(() => void refresh(), delay);
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      mounted.current = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [refresh]);

  return { snapshot, loading, error, lastUpdated, refresh };
}
