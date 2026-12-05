-- Reproduce the four-result contract used by milter_headers in Rspamd 3.4.
local callback = ...

local function check(score, expected)
  local task = { get_metric_score = function() return score end }
  local ok, err, add, remove, common = pcall(callback, task, {})
  assert(ok and not err)
  local headers = {}
  for key, value in pairs(add) do headers[key] = value end
  assert(remove['X-Lpanel-Spam-Score'] == 0)
  assert(remove['X-Lpanel-Authenticated-Sender'] == 0)
  for _ in pairs(common) do error('unexpected shared header data') end
  assert(headers['X-Lpanel-Spam-Score'] == expected)
  assert(headers['X-Lpanel-Authenticated-Sender'] == nil)
end

check({8.9}, '8')
check({-4}, '0')
check({150}, '100')
check(nil, '0')
check({12}, '12')
