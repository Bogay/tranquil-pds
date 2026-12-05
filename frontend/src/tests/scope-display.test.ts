import { expect, it } from "vitest";
import { groupByPrefix, groupByResource, type LabeledRow } from "../lib/scope-display.ts";

it("should rank the sections by resource", () => {
  const items = [{ resource: "repo" }, { resource: "atproto" }, { resource: "rpc" }, { resource: "atproto" }];
  expect(groupByResource(items, (item) => item.resource).map(([resource]) => resource)).toEqual([
    "atproto",
    "repo",
    "rpc",
  ]);
});

it("should group rows that have the same start to the NSID authority under prefix of said NSID start", () => {
  const row = (name: string, prefix?: string): LabeledRow<string> => ({
    item: prefix ? `${prefix}.${name}` : name,
    label: { name, prefix, literal: true },
  });
  const groups = groupByPrefix([
    row("star", "org.tangled.feed"),
    row("pull", "org.tangled.repo"),
    row("other", "dev.jola.bla"),
  ]);
  expect(groups.map(({ prefix, rows }) => [prefix, rows.map(({ label }) => label.name)])).toEqual([
    [undefined, ["dev.jola.bla.other"]],
    ["org.tangled", ["feed.star", "repo.pull"]],
  ]);
});
