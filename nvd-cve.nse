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
fallback. Results are sorted by CVSS score and capped per service.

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
--
-- @output
-- PORT   STATE SERVICE VERSION
-- 80/tcp open  http    Apache httpd 2.4.7
-- | nvd-cve:
-- |   5 of 23 vulnerabilities found for Apache httpd 2.4.7
-- |
-- |   [HIGH 8.2] CVE-2021-44224
-- |     A crafted URI sent to httpd configured as a forward proxy...
-- |     -> https://nvd.nist.gov/vuln/detail/CVE-2021-44224
-- |
-- |   [MEDIUM 6.5] CVE-2021-40438
-- |_    A crafted request uri-path can cause mod_proxy to forward...

author = "innocentito"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"vuln", "safe", "external"}

portrule = function(host, port)
  local v = port.version
  if not v then return false end
  if v.cpe and #v.cpe > 0 then return true end
  return v.product ~= nil and v.version ~= nil
end

local NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
local DESC_MAX = 180
local HTTP_TIMEOUT_MS = 15000
-- NVD pages results in publication order (oldest first), so sorting by CVSS
-- is only meaningful over the full result set. Fetch up to this many per
-- query; beyond that the response size stops being worth it.
local FETCH_LIMIT = 200

local API_KEY = stdnse.get_script_args("nvd-cve.api-key") or os.getenv("NVD_API_KEY")
local DEFAULT_LIMIT = tonumber(stdnse.get_script_args("nvd-cve.limit")) or 5
local RATE_LIMIT = API_KEY and 50 or 5
local RATE_WINDOW = 30

local function registry()
  nmap.registry["nvd-cve"] = nmap.registry["nvd-cve"] or { times = {}, cache = {} }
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

local function fetch(qs)
  throttle()
  local opts = { timeout = HTTP_TIMEOUT_MS, header = {} }
  if API_KEY then opts.header["apiKey"] = API_KEY end

  local response = http.get_url(NVD_URL .. "?" .. qs, opts)
  if not response then
    stdnse.debug1("NVD request failed (no response)")
    return nil
  end
  if response.status ~= 200 or not response.body then
    stdnse.debug1("NVD returned status %s", tostring(response.status))
    return nil
  end

  local ok, data = json.parse(response.body)
  if not ok then
    stdnse.debug1("NVD response was not valid JSON")
    return nil
  end
  return data
end

local function http_query(qs)
  local cache = registry().cache
  if cache[qs] then return cache[qs] end

  -- Script instances yield during HTTP; without a lock, every instance that
  -- checks the cache before the first response lands would fire the same
  -- request. Only successful responses are cached, so failures get retried.
  local mutex = nmap.mutex("nvd-cve:" .. qs)
  mutex "lock"
  if not cache[qs] then
    cache[qs] = fetch(qs)
  end
  mutex "done"
  return cache[qs]
end

local function shorten(text)
  text = (text or ""):gsub("%s+", " "):gsub("^%s+", ""):gsub("%s+$", "")
  if #text <= DESC_MAX then return text end
  return text:sub(1, DESC_MAX - 1) .. "..."
end

local function split_colon(s)
  local parts = {}
  for p in (s .. ":"):gmatch("([^:]*):") do
    parts[#parts+1] = p
  end
  return parts
end

local function cpe22_to_23(cpe22)
  local body = cpe22:gsub("^cpe:/", "")
  local parts = split_colon(body)
  while #parts < 11 do parts[#parts+1] = "*" end
  return "cpe:2.3:" .. table.concat(parts, ":")
end

-- Conservative version filter for keyword-search results: returns true if
-- the CVE either has a version range (we trust it covers our version) or
-- mentions the exact version string in a cpeMatch criteria.
local function version_matches(cve, version)
  if not version or version == "" then return true end
  local criteria = {}
  for _, cfg in ipairs(cve.configurations or {}) do
    for _, node in ipairs(cfg.nodes or {}) do
      for _, m in ipairs(node.cpeMatch or {}) do
        if m.versionStartIncluding or m.versionStartExcluding
           or m.versionEndIncluding or m.versionEndExcluding then
          return true
        end
        if m.criteria then criteria[#criteria+1] = m.criteria end
      end
    end
  end
  if #criteria == 0 then return true end
  local needle1 = ":" .. version .. ":"
  local needle2 = ":" .. version
  for _, c in ipairs(criteria) do
    if c:find(needle1, 1, true) or c:sub(-#needle2) == needle2 then
      return true
    end
  end
  return false
end

local function parse_results(data, version)
  local out = {}
  for _, v in ipairs(data.vulnerabilities or {}) do
    local cve = v.cve
    if cve and version_matches(cve, version) then
      local desc = ""
      for _, d in ipairs(cve.descriptions or {}) do
        if d.lang == "en" then
          desc = d.value or ""
          break
        end
      end
      if desc == "" and cve.descriptions and cve.descriptions[1] then
        desc = cve.descriptions[1].value or ""
      end
      local score, severity
      local m = cve.metrics or {}
      local v3 = (m.cvssMetricV31 and m.cvssMetricV31[1])
                 or (m.cvssMetricV30 and m.cvssMetricV30[1])
      if v3 then
        score = v3.cvssData.baseScore
        severity = v3.cvssData.baseSeverity
      elseif m.cvssMetricV2 and m.cvssMetricV2[1] then
        local mm = m.cvssMetricV2[1]
        score = mm.cvssData and mm.cvssData.baseScore
        severity = mm.baseSeverity
      end
      out[#out+1] = {
        id = cve.id,
        description = desc,
        score = score,
        severity = severity,
      }
    end
  end
  table.sort(out, function(a, b) return (a.score or 0) > (b.score or 0) end)
  -- When NVD returned the full result set, the post-filter count is the
  -- honest total; otherwise totalResults (pre-filter) is the best we have.
  local total = data.totalResults or #out
  if total <= #(data.vulnerabilities or {}) then total = #out end
  return out, total
end

local function truncate(list, n)
  for i = #list, n + 1, -1 do list[i] = nil end
  return list
end

local function lookup_by_cpe(cpe, limit)
  local cpe23 = cpe:sub(1, 5) == "cpe:/" and cpe22_to_23(cpe) or cpe
  local parts = split_colon(cpe23)
  local take = {}
  for i = 1, math.min(6, #parts) do take[i] = parts[i] end
  local match = table.concat(take, ":")
  local qs = "virtualMatchString=" .. url.escape(match)
             .. "&resultsPerPage=" .. tostring(FETCH_LIMIT)
  local data = http_query(qs)
  if not data then return {}, 0 end
  -- virtualMatchString already filters by version, so don't double-filter.
  local cves, total = parse_results(data, nil)
  return truncate(cves, limit), total
end

local function lookup_by_keyword(product, version, limit)
  local qs = "keywordSearch=" .. url.escape(product .. " " .. version)
             .. "&resultsPerPage=" .. tostring(FETCH_LIMIT)
  local data = http_query(qs)
  if not data then return {}, 0 end
  local cves, total = parse_results(data, version)
  return truncate(cves, limit), total
end

action = function(host, port)
  local v = port.version or {}
  local product = v.product or ""
  local version = v.version or ""
  local cpe = ""
  if v.cpe and #v.cpe > 0 then cpe = v.cpe[1] end

  if cpe == "" and (product == "" or version == "") then
    return nil
  end

  local cves, total = {}, 0
  if cpe ~= "" then
    cves, total = lookup_by_cpe(cpe, DEFAULT_LIMIT)
  end
  if #cves == 0 and product ~= "" and version ~= "" then
    cves, total = lookup_by_keyword(product, version, DEFAULT_LIMIT)
  end

  if #cves == 0 then return nil end

  local svc = product ~= "" and product or "unknown"
  if version ~= "" then svc = svc .. " " .. version end

  local lines = {}
  if total > #cves then
    lines[#lines+1] = string.format("%d of %d vulnerabilities found for %s", #cves, total, svc)
  else
    lines[#lines+1] = string.format("%d vulnerabilities found for %s", #cves, svc)
  end
  lines[#lines+1] = ""
  for i, c in ipairs(cves) do
    local sev = c.severity or "UNKNOWN"
    local score = c.score and tostring(c.score) or "?"
    lines[#lines+1] = string.format("[%s %s] %s", sev, score, c.id)
    lines[#lines+1] = "  " .. shorten(c.description)
    lines[#lines+1] = "  -> https://nvd.nist.gov/vuln/detail/" .. c.id
    if i < #cves then
      lines[#lines+1] = ""
    end
  end
  return "\n" .. table.concat(lines, "\n")
end
