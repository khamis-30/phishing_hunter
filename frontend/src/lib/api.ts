import { QueryClient } from "@tanstack/react-query";
import type { Me } from "./types";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public fields: Record<string, string> = {},
  ) {
    super(message);
  }
}

let csrf = "";
export function rememberSession(me: Me) {
  csrf = me.csrf_token;
  return me;
}

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  let reply: Response;
  try {
    reply = await fetch(`/api${path}`, {
      method,
      credentials: "same-origin",
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(method === "GET" ? {} : { "X-CSRF-Token": csrf }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The server cannot be reached. Check your connection and try again.");
  }
  if (reply.status === 204) return undefined as T;
  const data = await reply.json().catch(() => null);
  if (!reply.ok) {
    if (reply.status === 401 && !path.startsWith("/auth/") && !path.startsWith("/invitations/"))
      client.setQueryData(["me"], null);
    const fallback =
      reply.status >= 500
        ? "The server is not answering right now. Try again shortly."
        : "The request failed.";
    throw new ApiError(reply.status, data?.error?.message ?? fallback, data?.error?.fields ?? {});
  }
  return data as T;
}

export const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      retry: (count, error) =>
        count < 2 && !(error instanceof ApiError && error.status in { 401: 1, 403: 1, 404: 1, 422: 1 }),
    },
  },
});

export async function loadMe(): Promise<Me | null> {
  try {
    return rememberSession(await api<Me>("/auth/me"));
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) return null;
    throw error;
  }
}

/** Use after signing in or changing organization, so nothing from the old one stays on screen. */
export function enter(me: Me) {
  rememberSession(me);
  client.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
  client.setQueryData(["me"], me);
}

export const message = (error: unknown) => (error instanceof Error ? error.message : "Something went wrong.");
