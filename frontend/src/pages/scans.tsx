import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router";
import { isActive } from "@/components/domain";
import { ScanTable } from "@/components/scan-table";
import { Button, Empty, Loaded, PageHeader, Pager, Panel, Select } from "@/components/ui";
import { api } from "@/lib/api";
import { useTitle } from "@/lib/session";
import type { Brand, Page, Scan } from "@/lib/types";

export default function Scans() {
  useTitle("Scans");
  const [params, setParams] = useSearchParams();
  const page = Number(params.get("page")) || 1;
  const filters = new URLSearchParams([...params].filter(([k, v]) => k !== "page" && v));
  const brands = useQuery({ queryKey: ["brands"], queryFn: () => api<Brand[]>("/brands") });
  const query = useQuery({
    queryKey: ["scans", filters.toString(), page],
    queryFn: () => api<Page<Scan>>(`/scans?${filters}&page=${page}`),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => (q.state.data?.items.some((s) => isActive(s.status)) ? 1500 : 20_000),
  });
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(filters);
    if (v) next.set(k, v);
    else next.delete(k);
    setParams(next, { replace: true });
  };
  return (
    <>
      <PageHeader
        title="Scans"
        description="Each scan looks for lookalikes of one brand and records what it finds."
        actions={
          <Button variant="primary" asChild>
            <Link to="/brands">Choose a brand to scan</Link>
          </Button>
        }
      />
      <Panel flush>
        <div className="flex flex-wrap gap-3 border-b border-line p-4">
          <Select
            aria-label="Brand"
            className="w-52"
            value={params.get("brand_id") ?? ""}
            onChange={(e) => set("brand_id", e.target.value)}
          >
            <option value="">All brands</option>
            {brands.data?.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Status"
            className="w-52"
            value={params.get("status") ?? ""}
            onChange={(e) => set("status", e.target.value)}
          >
            <option value="">Any status</option>
            <option value="active">Waiting or running</option>
            <option value="finished">Finished</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </Select>
        </div>
        <Loaded query={query}>
          {(d) =>
            d.items.length ? (
              <>
                <ScanTable scans={d.items} />
                <Pager
                  page={d.page}
                  size={d.size}
                  total={d.total}
                  onPage={(p) => setParams(new URLSearchParams([...filters, ["page", String(p)]]))}
                />
              </>
            ) : filters.size ? (
              <Empty
                title="No scans match"
                action={<Button onClick={() => setParams({})}>Clear filters</Button>}
              />
            ) : (
              <Empty title="No scans yet">
                Open a brand and start a scan. You can watch each stage here as it runs.
              </Empty>
            )
          }
        </Loaded>
      </Panel>
    </>
  );
}
