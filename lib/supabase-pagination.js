"use strict";

async function fetchAllRows(buildQuery, pageSize = 1000) {
  if (typeof buildQuery !== "function") {
    throw new Error("A query builder function is required.");
  }
  if (!Number.isSafeInteger(pageSize) || pageSize <= 0) {
    throw new Error("Page size must be a positive safe integer.");
  }

  const rows = [];
  let start = 0;

  while (true) {
    const { data, error } = await buildQuery(start, start + pageSize - 1);
    if (error) {
      throw new Error("Could not retrieve all database rows.");
    }

    const page = data || [];
    rows.push(...page);

    if (page.length < pageSize) break;
    start += pageSize;
  }

  return rows;
}

module.exports = { fetchAllRows };
