import { useCallback, useEffect, useState } from "react";
import { get } from "./api";

/** Reads one address of the API. `reload` reads it again. */
export function useData<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<number | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    if (path === null) return;
    let current = true;
    setLoading(true);
    get<T>(path)
      .then((value) => { if (current) { setData(value); setError(null); } })
      .catch((e) => { if (current) setError(e?.status ?? 0); })
      .finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [path, turn]);
  const reload = useCallback(() => setTurn((n) => n + 1), []);
  return { data, error, loading, reload };
}
