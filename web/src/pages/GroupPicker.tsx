import { useState } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import { Select } from "antd";
import { api, type Group, type Page } from "../api/client";

/** Groups of a policy that keeps only their ids: search to add, names looked up for the ones already chosen. */
export function GroupPicker({ id, label, value, onChange }: { id: string; label: string; value: string[]; onChange: (ids: string[]) => void }) {
  const [q, setQ] = useState("");
  const found = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const chosen = useQueries({ queries: value.map((g) => ({ queryKey: ["group", g, "detail"], queryFn: () => api<Group>(`/admin/v1/groups/${g}`), retry: false })) });
  const names = new Map<string, string>([
    ...(found.data?.items ?? []).map((g): [string, string] => [g.id, g.displayName]),
    ...chosen.flatMap((c): [string, string][] => (c.data ? [[c.data.id, c.data.displayName]] : [])),
  ]);
  const ids = [...new Set([...value, ...(found.data?.items ?? []).map((g) => g.id)])];
  return (
    <Select id={id} aria-label={label} mode="multiple" showSearch filterOption={false} onSearch={setQ} value={value} onChange={onChange} loading={found.isFetching}
      options={ids.map((g) => ({ value: g, label: names.get(g) ?? g }))} />
  );
}
