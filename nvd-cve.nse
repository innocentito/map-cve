local http = require "http"
local json = require "json"
local nmap = require "nmap"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"
local url = require "url"

description = [[
Looks up CVEs for detected services against the NVD (National Vulnerability
Database) API. Requires version detection (-sV).

Uses CPE-based lookup when nmap provides a CPE, with a keyword-search
fallback. Results are sorted by CVSS score and capped per service. Services
without a detected version are skipped, because every CVE ever filed for the
product would match.

If NVD cannot be queried, the script says so in its output: no output means
no CVEs were found, not that the lookup failed.

Rate limits: 5/30s anonymous, 50/30s with an API key. Provide the key via
either the NVD_API_KEY environment variable or
`--script-args nvd-cve.api-key=<key>`. Override the per-service cap with
`--script-args nvd-cve.limit=<n>`.

Successful NVD responses are cached for the duration of the nmap run, so
the same service detected on N hosts only costs one API call.
]]

---
-- @usage nmap -sV --script nvd-cve <target>
-- @args nvd-cve.api-key  NVD API key (overrides NVD_API_KEY env var)
-- @args nvd-cve.limit    Max CVEs to show per service (default 5)
-- @args nvd-cve.api-url  Alternative API endpoint, e.g. an NVD mirror. The API
--                        key is sent there too.
--
-- @output
-- PORT   STATE SERVICE VERSION
-- 80/tcp open  http    Apache httpd 2.4.7
-- | nvd-cve:
-- |   5 of 23 vulnerabilities found for Apache httpd 2.4.7
-- |
-- |   [CRITICAL 9.0] CVE-2021-40438
-- |     A crafted request uri-path can cause mod_proxy to forward...
-- |     -> https://nvd.nist.gov/vuln/detail/CVE-2021-40438
-- |
-- |   [HIGH 8.2] CVE-2021-44224
-- |     A crafted URI sent to httpd configured as a forward proxy...
-- |_    -> https://nvd.nist.gov/vuln/detail/CVE-2021-44224
--
-- @xmloutput
-- <elem key="service">Apache httpd 2.4.7</elem>
-- <elem key="total">23</elem>
-- <table key="cves">
--   <table>
--     <elem key="id">CVE-2021-40438</elem>
--     <elem key="severity">CRITICAL</elem>
--     <elem key="score">9.0</elem>
--     <elem key="description">...</elem>
--     <elem key="url">https://nvd.nist.gov/vuln/detail/CVE-2021-40438</elem>
--   </table>
-- </table>

author = "innocentito"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"vuln", "safe", "external"}

portrule = function(host, port)
  local v = port.version
  if not v then return false end
  if v.cpe and #v.cpe > 0 then return true end
  return v.product ~= nil and v.version ~= nil
end

local NVD_URL = stdnse.get_script_args("nvd-cve.api-url")
                or "https://services.nvd.nist.gov/rest/json/cves/2.0"
local DESC_MAX = 180
local HTTP_TIMEOUT_MS = 30000
-- nmap's http library rejects bodies over 2 MB by default. NVD records often
-- exceed 10 KB each, so a single page can be larger than that.
local MAX_BODY_SIZE = 64 * 1024 * 1024
-- NVD returns the oldest CVEs first, so sorting by CVSS is only meaningful over
-- the full result set. Page through it up to MAX_RESULTS.
local PAGE_SIZE = 500
local MAX_RESULTS = 2000
-- Seconds to wait before each retry of a throttled or failed request.
local RETRY_DELAYS = { 10, 30 }
-- After a request has used up its retries, fail fast for this many seconds
-- instead of making every remaining service wait through the same outage.
local COOLDOWN = 60

local API_KEY = stdnse.get_script_args("nvd-cve.api-key") or os.getenv("NVD_API_KEY")
if API_KEY == "" then API_KEY = nil end
local LIMIT = math.max(1, math.floor(tonumber(stdnse.get_script_args("nvd-cve.limit")) or 5))
local RATE_LIMIT = API_KEY and 50 or 5
local RATE_WINDOW = 30

-- nmap and NVD name some vendors differently. Both names are queried.
local CPE_ALIASES = {
  ["igor_sysoev:nginx"] = "f5:nginx",
  ["mysql:mysql"] = "oracle:mysql",
}

local function registry()
  nmap.registry["nvd-cve"] = nmap.registry["nvd-cve"]
                             or { times = {}, cache = {}, down_until = 0 }
  return nmap.registry["nvd-cve"]
end

local function throttle()
  local times = registry().times
  while true do
    local now = os.time()
    while #times > 0 and (now - times[1]) > RATE_WINDOW do
      table.remove(times, 1)
    end
    if #times < RATE_LIMIT then
      table.insert(times, now)
      return
    end
    stdnse.sleep(RATE_WINDOW - (now - times[1]) + 1)
  end
end

-- Returns the decoded page, or nil and an error message.
local function fetch_page(qs)
  local reg = registry()
  local err
  for attempt = 1, #RETRY_DELAYS + 1 do
    if os.time() < reg.down_until then
      return nil, reg.down_reason
    end
    throttle()
    local opts = {
      timeout = HTTP_TIMEOUT_MS,
      max_body_size = MAX_BODY_SIZE,
      no_cache = true,
      header = {},
    }
    if API_KEY then opts.header["apiKey"] = API_KEY end

    local response = http.get_url(NVD_URL .. "?" .. qs, opts)
    local status = response and response.status
    if status == 200 and response.body then
      local ok, data = json.parse(response.body)
      if ok and type(data) == "table" then return data end
      err = "invalid JSON in response"
    elseif status then
      -- NVD explains errors (such as an invalid API key) in this header.
      local message = response.header and response.header["message"]
      err = "HTTP " .. status .. (message and message ~= "" and " - " .. message or "")
      if status ~= 403 and status ~= 429 and status < 500 then
        stdnse.debug1("NVD request failed: %s", err)
        return nil, err
      end
    else
      err = "no response"
    end
    stdnse.debug1("NVD request failed (attempt %d): %s", attempt, err)
    if RETRY_DELAYS[attempt] then stdnse.sleep(RETRY_DELAYS[attempt]) end
  end
  reg.down_until = os.time() + COOLDOWN
  reg.down_reason = err
  return nil, err
end

local function shorten(text)
  text = (text or ""):gsub("%s+", " "):gsub("^%s+", ""):gsub("%s+$", "")
  if #text <= DESC_MAX then return text end
  local cut = DESC_MAX - 3
  -- Do not cut through a multi-byte UTF-8 character.
  while cut > 0 and (text:byte(cut + 1) & 0xC0) == 0x80 do cut = cut - 1 end
  return text:sub(1, cut) .. "..."
end

local function split_colon(s)
  local parts = {}
  for p in (s .. ":"):gmatch("([^:]*):") do
    parts[#parts+1] = p
  end
  return parts
end

-- Splits a version into numbers and words: "7.4p1" -> {7, 4, "p", 1}
local function tokenize(version)
  local tokens = {}
  for digits, word in version:lower():gmatch("(%d*)(%a*)") do
    if digits ~= "" then tokens[#tokens+1] = tonumber(digits) end
    if word ~= "" then tokens[#tokens+1] = word end
  end
  return tokens
end

local PRERELEASE = { alpha = true, beta = true, dev = true, pre = true, preview = true, rc = true }

-- Order of a token relative to others: pre-release < end of string < word < number
local function rank(token)
  if token == nil then return 1 end
  if type(token) == "number" then return 3 end
  return PRERELEASE[token] and 0 or 2
end

-- Returns -1, 0 or 1. Trailing zeros are ignored, so 1.0 equals 1.0.0.
local function compare_versions(a, b)
  local ta, tb = tokenize(a), tokenize(b)
  for i = 1, math.max(#ta, #tb) do
    local x, y = ta[i], tb[i]
    if x == nil and type(y) == "number" then x = 0 end
    if y == nil and type(x) == "number" then y = 0 end
    if x ~= y then
      local rx, ry = rank(x), rank(y)
      if rx ~= ry then return rx < ry and -1 or 1 end
      return x < y and -1 or 1
    end
  end
  return 0
end

-- Reduces nmap's version text to one comparable version: "9.2p1 Debian 2" ->
-- "9.2p1". Returns nil for ranges such as "3.X - 4.X" or "5.0 or later".
local function clean_version(version)
  if not version or version:find(" - ", 1, true) or version:find("or later", 1, true) then
    return nil
  end
  local v = version:match("^[vV]?(%d[%w%.%-_+~]*)")
  if not v or v:lower():find("%.x") then return nil end
  return v
end

local function match_covers(m, version)
  if m.vulnerable == false then return false end
  local from_inc, from_exc = m.versionStartIncluding, m.versionStartExcluding
  local to_inc, to_exc = m.versionEndIncluding, m.versionEndExcluding
  if from_inc or from_exc or to_inc or to_exc then
    return not ((from_inc and compare_versions(version, from_inc) < 0)
             or (from_exc and compare_versions(version, from_exc) <= 0)
             or (to_inc and compare_versions(version, to_inc) > 0)
             or (to_exc and compare_versions(version, to_exc) >= 0))
  end
  -- cpe:2.3:part:vendor:product:version:update:...
  local parts = split_colon((m.criteria or ""):gsub("\\:", "_"):gsub("\\", ""))
  local cpe_version, update = parts[6], parts[7]
  if cpe_version == "*" then return true end
  if not cpe_version or cpe_version == "" or cpe_version == "-" then return false end
  if update and update ~= "" and update ~= "*" and update ~= "-"
     and compare_versions(version, cpe_version .. update) == 0 then
    return true
  end
  return compare_versions(version, cpe_version) == 0
end

-- Version filter for keyword-search results. CVEs that NVD has not analysed
-- yet have no configurations; they are kept, since their description matched.
local function version_matches(cve, version)
  local seen = false
  for _, cfg in ipairs(cve.configurations or {}) do
    for _, node in ipairs(cfg.nodes or {}) do
      for _, m in ipairs(node.cpeMatch or {}) do
        seen = true
        if match_covers(m, version) then return true end
      end
    end
  end
  return not seen
end

-- v3 is preferred over v4 so that scores within a list stay comparable.
local METRICS = { "cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2" }

local function get_cvss(cve)
  for _, name in ipairs(METRICS) do
    local list = (cve.metrics or {})[name]
    if list and list[1] then
      local metric = list[1]
      for _, m in ipairs(list) do
        if m.type == "Primary" then metric = m break end
      end
      local data = metric.cvssData or {}
      if data.baseScore then
        return data.baseScore, data.baseSeverity or metric.baseSeverity
      end
    end
  end
end

local function get_description(cve)
  local list = cve.descriptions or {}
  for _, d in ipairs(list) do
    if d.lang == "en" then return d.value or "" end
  end
  return list[1] and list[1].value or ""
end

-- Fetches all pages of a query. Returns a result table:
--   cves     matching CVEs
--   error    message if a request failed (cves may then be incomplete)
--   skipped  number of CVEs not examined because of MAX_RESULTS
local function run_query(qs, version)
  local result = { cves = {}, skipped = 0 }
  local start, total = 0, nil
  repeat
    local data, err = fetch_page(("%s&resultsPerPage=%d&startIndex=%d"):format(qs, PAGE_SIZE, start))
    if not data then
      result.error = err
      break
    end
    for _, v in ipairs(data.vulnerabilities or {}) do
      local cve = v.cve
      if cve and cve.vulnStatus ~= "Rejected"
         and (not version or version_matches(cve, version)) then
        local score, severity = get_cvss(cve)
        result.cves[#result.cves+1] = {
          id = cve.id,
          score = score,
          severity = severity,
          description = shorten(get_description(cve)),
        }
      end
    end
    start = start + PAGE_SIZE
    if not total then
      total = data.totalResults or 0
      if total > MAX_RESULTS then
        -- Too many: after the first page, continue with the newest ones.
        result.skipped = total - MAX_RESULTS
        start = start + result.skipped
      end
    end
  until start >= total
  return result
end

local function query(qs, version)
  local cache = registry().cache
  local key = qs .. "|" .. (version or "")
  if cache[key] then return cache[key] end

  -- Script instances yield during HTTP; without a lock, every instance that
  -- checks the cache before the first response lands would fire the same
  -- request. Only complete results are cached, so failures get retried.
  local mutex = nmap.mutex("nvd-cve:" .. key)
  mutex "lock"
  local result = cache[key]
  if not result then
    result = run_query(qs, version)
    if not result.error then cache[key] = result end
  end
  mutex "done"
  return result
end

-- Picks the CPE describing the service itself. nmap may also list the
-- operating system, whose CVEs do not belong to this port.
local function pick_cpe(cpes)
  for _, cpe in ipairs(cpes or {}) do
    if cpe:find("^cpe:/a:") then return cpe end
  end
end

-- Turns an nmap CPE (2.2 URI) into virtualMatchString values, one per known
-- vendor name. Returns nil if neither the CPE nor nmap provides a version.
local function match_strings(cpe, version)
  local parts = split_colon((cpe:gsub("^cpe:/", "")))
  for i, p in ipairs(parts) do
    p = p:gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex, 16)) end)
    parts[i] = p:gsub("%s", "_"):gsub("[^%w%._%-]", "\\%0")
  end
  local product = (parts[2] or "") .. ":" .. (parts[3] or "")
  local ver = parts[4]
  if not ver or ver == "" or ver == "*" or ver == "-" then
    ver = version and version:gsub("[^%w%._%-]", "\\%0")
  end
  if not ver then return nil end
  local out = { ("cpe:2.3:a:%s:%s"):format(product, ver) }
  if CPE_ALIASES[product] then
    table.insert(out, 1, ("cpe:2.3:a:%s:%s"):format(CPE_ALIASES[product], ver))
  end
  return out
end

-- Merges src into dst, dropping duplicate CVE IDs.
local function merge(dst, src)
  for _, c in ipairs(src.cves) do
    if not dst.seen[c.id] then
      dst.seen[c.id] = true
      dst.cves[#dst.cves+1] = c
    end
  end
  dst.error = dst.error or src.error
  dst.skipped = dst.skipped + src.skipped
end

action = function(host, port)
  local v = port.version or {}
  local product = v.product or ""
  local version = clean_version(v.version)
  local cpe = pick_cpe(v.cpe)

  local svc = product ~= "" and product or cpe
  if not svc then return nil end
  if v.version and v.version ~= "" then svc = svc .. " " .. v.version end

  local matches = cpe and match_strings(cpe, version)
  if not matches and not (product ~= "" and version) then
    if not cpe then return nil end
    return ("No exact version detected for %s, CVE lookup skipped"):format(svc)
  end

  local result = { cves = {}, seen = {}, skipped = 0 }
  for _, m in ipairs(matches or {}) do
    -- virtualMatchString already filters by version.
    merge(result, query("virtualMatchString=" .. url.escape(m)))
  end
  if #result.cves == 0 and product ~= "" and version then
    merge(result, query("keywordSearch=" .. url.escape(product .. " " .. version), version))
  end

  local cves, total = result.cves, #result.cves
  if total == 0 and not result.error then return nil end

  table.sort(cves, function(a, b)
    local sa, sb = a.score or 0, b.score or 0
    if sa ~= sb then return sa > sb end
    return a.id > b.id
  end)

  local out = stdnse.output_table()
  local lines = {}
  out.service = svc
  if result.error then
    out.error = "NVD lookup failed: " .. result.error
    lines[#lines+1] = ("ERROR: NVD lookup for %s failed (%s)"):format(svc, result.error)
    lines[#lines+1] = total > 0 and "Results below are incomplete."
                      or "This does not mean that there are no vulnerabilities."
  end
  if result.skipped > 0 then
    out.skipped = result.skipped
    lines[#lines+1] = ("Note: %d older CVEs were not examined"):format(result.skipped)
  end
  out.total = total

  if total > 0 then
    local shown = math.min(total, LIMIT)
    local count = shown < total and ("%d of %d"):format(shown, total) or tostring(total)
    lines[#lines+1] = ("%s %s found for %s"):format(
      count, total == 1 and "vulnerability" or "vulnerabilities", svc)
    out.cves = {}
    for i = 1, shown do
      local c = cves[i]
      local link = "https://nvd.nist.gov/vuln/detail/" .. c.id
      local entry = stdnse.output_table()
      entry.id = c.id
      entry.severity = c.severity or "UNKNOWN"
      entry.score = c.score and ("%.1f"):format(c.score) or "?"
      entry.description = c.description
      entry.url = link
      out.cves[i] = entry

      lines[#lines+1] = ""
      lines[#lines+1] = ("[%s %s] %s"):format(entry.severity, entry.score, c.id)
      lines[#lines+1] = "  " .. c.description
      lines[#lines+1] = "  -> " .. link
    end
  end
  return out, "\n" .. table.concat(lines, "\n")
end
