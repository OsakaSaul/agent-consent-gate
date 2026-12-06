// Record reader copied from Counterparty Check (MIT); the free public server is the default endpoint.
// Counterparty Check: the record reader. Pure functions plus one fetch of the free, no-key record tools.
// Rules it enforces (an agent only sees what these functions return):
//   - a name is not an identifier: a row counts for the company only when its filer or employer name matches the name asked for;
//     other rows are listed as similar names and counted for nothing
//   - "nothing found" is never a finding, and a search that did not run is "not checked", never "nothing found"
//   - every fact carries the link to the record it came from; there is no score and no verdict
export const ENDPOINT = "https://foxapis.com/mcp/data";
// The same four lookups are also served by the public free server, which has its own larger daily allowance and the tool names below (T3965).
// The page uses it only when the visitor switched it on in their own browser (see app.js); everyone else stays on ENDPOINT.
export const ENDPOINT_FREE = "https://foxapis.com/mcp/free";
const FREE_TOOL = Object.freeze({ identity: "search_sec_company_ids", raises: "search_form_d_filers", layoffs: "search_layoff_notices", releases: "check_still_shipping" });

const SUFFIX = /\b(?:incorporated|inc|corporation|corp|company|co|llc|l l c|ltd|limited|lp|l p|llp|plc|pbc|holdings?)\b/g;

/** A name reduced for comparison. A trailing site code in brackets, as state notices write it ("Intel Corporation (SC-12)"), is not part of the name. */
export function normalName(value) {
  return String(value || "").toLowerCase().replace(/\([^)]*\)\s*$/, " ").replace(/&/g, " and ").replace(/[^a-z0-9]+/g, " ")
    .replace(SUFFIX, " ").replace(/\s+/g, " ").trim();
}

export const SOURCES = Object.freeze({
  identity: { tool: "free_cik_lookup", arg: "company", label: "SEC company ID", what: "companies that file with the US securities regulator" },
  raises: { tool: "free_form_d_search", arg: "company", label: "Private fundraising notices (Form D)", what: "notices of a private sale of securities that we hold" },
  layoffs: { tool: "free_warn_search", arg: "company", label: "State layoff notices (WARN)", what: "state layoff notices that we hold" },
  releases: { tool: "free_still_shipping", arg: "product", label: "Latest public releases", what: "release dates of the developer tools and APIs we track" },
});

/** Reads one tool reply. Returns { state: "ok", rows } | { state: "limit" } | { state: "error", message }. */
export function readReply(body) {
  if (!body || body.error) return { state: "error", message: String(body?.error?.message || "No answer.") };
  const result = body.result || {};
  let data = result.structuredContent;
  if (!data) {
    const text = String(result.content?.[0]?.text || "");
    try { data = JSON.parse(text); } catch {
      // A search the server did not run answers in words only ("Too many searches at once...", "The free lookup could not run just now..."): show those words.
      const said = text.split("\n")[0].trim();
      return { state: "error", message: result.isError && said ? said.slice(0, 240) : "The answer could not be read." };
    }
  }
  if (data.limit_reached) return { state: "limit" };
  if (result.isError || data.error) return { state: "error", message: String(data.error || "The search did not run.") };
  // The still-shipping tool answers with the product it tracks and its dated entries, not with "results": read them as rows so a tracked tool is not shown as "nothing".
  const rows = Array.isArray(data.results) ? data.results
    : Array.isArray(data.entries) && data.name ? data.entries.map((e) => ({ name: data.name, date: e.date, link: e.link })) : [];
  return { state: "ok", rows, data };
}

const BUSY = /^Too many searches at once/;
const pause = (ms) => new Promise((done) => setTimeout(done, ms));

/** One source. A "too many at once" answer is not counted by the server, so it is asked once more after a short wait. */
export async function runSource(key, name, options = {}) {
  const first = await askSource(key, name, options);
  if (first.state !== "error" || !BUSY.test(first.message)) return first;
  await pause(options.retryAfterMs ?? 8000);
  return askSource(key, name, options);
}

async function askSource(key, name, { fetchImpl = fetch, signal, endpoint = ENDPOINT_FREE } = {}) {
  const source = SOURCES[key];
  const tool = endpoint === ENDPOINT_FREE ? FREE_TOOL[key] : source.tool;
  try {
    const response = await fetchImpl(endpoint, {
      method: "POST", signal,
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: { [source.arg]: name } } }),
    });
    if (!response.ok) return { state: "error", message: `The search answered ${response.status}.` };
    const text = await response.text();
    const framed = text.match(/^data: (.*)$/m);
    return readReply(JSON.parse(framed ? framed[1] : text));
  } catch (error) {
    return { state: "error", message: error?.name === "AbortError" ? "The search was stopped." : "The search could not be reached." };
  }
}

const safeLink = (value) => (/^https:\/\/[^\s"'<>]+$/.test(String(value || "")) ? String(value) : null);

/** One source's rows split into the rows under the same name and rows under similar names. */
export function splitRows(name, rows) {
  const want = normalName(name);
  const same = [], similar = [];
  for (const row of rows || []) {
    const item = { name: String(row.name || ""), date: row.date || null, state: row.state || null, link: safeLink(row.link) };
    if (row.cik != null) item.cik = String(row.cik);
    if (!item.name || !item.link) continue; /* a row without its record is not shown */
    (want && normalName(item.name) === want ? same : similar).push(item);
  }
  return { same, similar };
}

/** The finding for one source, in plain words with no judgement. */
export function finding(key, name, reply) {
  const source = SOURCES[key];
  if (reply.state === "limit") return { source: key, label: source.label, status: "not_checked", reason: "limit", summary: "Not checked: the free searches for today are used up on this browser; saved examples still work.", records: [], similar: [] };
  if (reply.state !== "ok") return { source: key, label: source.label, status: "not_checked", summary: `Not checked: ${reply.message}`, records: [], similar: [] };
  const { same, similar } = splitRows(name, reply.rows);
  if (!same.length) {
    return { source: key, label: source.label, status: "none_under_name", records: [], similar: similar.slice(0, 5),
      summary: `Nothing under this exact name in ${source.what}. That is not a warning sign: many sound businesses have no such record.` + (similar.length ? " Records under similar names are listed apart and are not counted." : "") };
  }
  return { source: key, label: source.label, status: "found", records: same.slice(0, 10), similar: similar.slice(0, 5),
    summary: `${same.length === 1 ? "1 record" : `${same.length} records`} under this name in what was returned (at most 10 rows per search). A matching name does not prove it is the same business: open the record to check.` };
}

/** Who might be meant. Never picks one: two filers under one name stay two. */
export function candidates(name, reply) {
  if (reply.state !== "ok") return { status: "not_checked", list: [] };
  const { same, similar } = splitRows(name, reply.rows);
  const status = same.length === 1 ? "one_name_match" : same.length > 1 ? "several_name_matches" : "no_name_match";
  return { status, list: same, similar: similar.slice(0, 8) };
}

/** The whole check. sources: which record searches to run (each uses one free search). */
export async function checkCompany(name, { sources = ["identity", "raises", "layoffs"], fetchImpl, signal, retryAfterMs, endpoint } = {}) {
  const asked = String(name || "").trim();
  if (normalName(asked).length < 2) return { ok: false, reason: "Type the business name, at least two letters." };
  const findings = [];
  for (const key of sources) {
    if (!SOURCES[key]) continue;
    findings.push(finding(key, asked, await runSource(key, asked, { fetchImpl, signal, retryAfterMs, endpoint })));
  }
  return { ok: true, asked, checkedAt: new Date().toISOString(), findings, verdict: null,
    note: "This lists public records under the name you typed, each with its link. It does not say whether to deal with the business." };
}
