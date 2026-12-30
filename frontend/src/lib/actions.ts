import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { toast } from "sonner";
import { api, message } from "./api";
import type { Scan } from "./types";

/** Queue a scan and open its page, where the real progress is shown. */
export function useStartScan() {
  const navigate = useNavigate();
  const client = useQueryClient();
  return useMutation({
    mutationFn: (path: string) => api<{ id: string }>(path, "POST", path.endsWith("/retry") ? undefined : {}),
    onSuccess: ({ id }) => {
      void client.invalidateQueries();
      navigate(`/scans/${id}`);
    },
    onError: (error) => toast.error(message(error)),
  });
}

export function useCancelScan() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<Scan>(`/scans/${id}/cancel`, "POST"),
    onSuccess: (scan) => {
      toast.success(scan.status === "cancelled" ? "Scan cancelled" : "The scan is stopping");
      void client.invalidateQueries();
    },
    onError: (error) => toast.error(message(error)),
  });
}
