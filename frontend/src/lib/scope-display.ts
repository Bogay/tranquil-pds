const RESOURCE_ORDER = ["atproto", "transition", "account", "identity", "repo", "blob", "rpc"];

export function groupBy<T, K extends string | undefined>(
  items: readonly T[],
  keyOf: (item: T) => K,
): ReadonlyMap<K, readonly T[]> {
  return items.reduce((groups, item) => {
    const key = keyOf(item);
    return groups.set(key, [...(groups.get(key) ?? []), item]);
  }, new Map<K, readonly T[]>());
}

export function groupByResource<T>(
  items: readonly T[],
  resourceOf: (item: T) => string,
): readonly (readonly [string, readonly T[]])[] {
  const rank = (resource: string): number => {
    const at = RESOURCE_ORDER.indexOf(resource);
    return at === -1 ? RESOURCE_ORDER.length : at;
  };
  return [...groupBy(items, resourceOf)].sort(([a], [b]) => rank(a) - rank(b));
}

export interface RowLabel {
  readonly prefix?: string;
  readonly name: string;
  readonly tag?: string;
}

export type EntryLabel = RowLabel & { readonly literal: boolean };

export interface LabeledRow<T> {
  readonly item: T;
  readonly label: EntryLabel;
}

export interface PrefixGroup<T> {
  readonly prefix?: string;
  readonly rows: readonly LabeledRow<T>[];
}

const domainOf = ({ prefix }: RowLabel): string | undefined => prefix?.split(".").slice(0, 2).join(".");

const fullName = ({ prefix, name }: RowLabel): string => (prefix ? `${prefix}.${name}` : name);

function sharedPrefix(prefixes: readonly string[]): string {
  const [first, ...rest] = prefixes.map((prefix) => prefix.split("."));
  const diverges = first.findIndex((segment, i) => rest.some((other) => other[i] !== segment));
  return first.slice(0, diverges === -1 ? first.length : diverges).join(".");
}

function prefixGroup<T>(rows: readonly LabeledRow<T>[], grouped: boolean): PrefixGroup<T> {
  const prefix = grouped ? sharedPrefix(rows.map(({ label }) => label.prefix ?? "")) : undefined;
  return {
    prefix,
    rows: rows.map(({ item, label }) => ({
      item,
      label: { ...label, prefix, name: prefix ? fullName(label).slice(prefix.length + 1) : fullName(label) },
    })),
  };
}

export function groupByPrefix<T>(rows: readonly LabeledRow<T>[]): readonly PrefixGroup<T>[] {
  const byDomain = groupBy(rows, ({ label }) => domainOf(label));
  const keyOf = ({ label }: LabeledRow<T>): string | undefined => {
    const domain = domainOf(label);
    return domain !== undefined && (byDomain.get(domain)?.length ?? 0) > 1 ? domain : undefined;
  };
  return [...groupBy(rows, keyOf)]
    .map(([key, members]) => prefixGroup(members, key !== undefined))
    .sort((a, b) => (a.prefix ?? "").localeCompare(b.prefix ?? ""));
}
