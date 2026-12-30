import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, loadMe } from "./api";
import type { Me, Member, Meta, Role } from "./types";

export const useSession = () => useQuery({ queryKey: ["me"], queryFn: loadMe, staleTime: 60_000 });

/** The signed-in person. Only for pages inside the signed-in area. */
export function useMe(): Me {
  const { data } = useSession();
  if (!data) throw new Error("Not signed in");
  return data;
}
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };
/** Hides buttons a role cannot use. The server makes the real decision. */
export const useCan = (role: Role) => RANK[useMe().organization.role] >= RANK[role];

export const useMembers = () => useQuery({ queryKey: ["members"], queryFn: () => api<Member[]>("/members") });
export const useMeta = () =>
  useQuery({ queryKey: ["meta"], queryFn: () => api<Meta>("/meta"), staleTime: Infinity });

export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} · Phish-Hunter`;
  }, [title]);
}
