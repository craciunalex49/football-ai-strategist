"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { fetchAllRows } = require("../lib/supabase-pagination");

test("fetches every page until a short page is returned", async () => {
  const pages = [[1, 2], [3, 4], [5]];
  const ranges = [];
  const rows = await fetchAllRows(async (start, end) => {
    ranges.push([start, end]);
    return { data: pages[start / 2], error: null };
  }, 2);

  assert.deepEqual(rows, [1, 2, 3, 4, 5]);
  assert.deepEqual(ranges, [[0, 1], [2, 3], [4, 5]]);
});

test("returns an empty array when the first page is empty", async () => {
  assert.deepEqual(await fetchAllRows(async () => ({ data: [], error: null })), []);
});

test("rejects invalid page sizes and query errors", async () => {
  await assert.rejects(() => fetchAllRows(async () => ({ data: [] }), 0), /positive safe integer/);
  await assert.rejects(() => fetchAllRows(async () => ({ data: null, error: new Error("db") })), /Could not retrieve/);
});
