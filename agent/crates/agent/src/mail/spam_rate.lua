-- Rspamd watches the file inode and atomically replaces its lookup table.
local accounts, redis, params
if rate then
  accounts = assert(rspamd_config:add_kv_map('file:///etc/rspamd/lpanel-accounts.map',
    'Lpanel SMTP account ownership'))
  redis = require 'lua_redis'
  params = assert(redis.parse_redis_server('lpanel_account_rate'))
end

local charge = [[
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local limit = tonumber(ARGV[1])
local capacity = 60000 * limit
local remaining = {}
for i, key in ipairs(KEYS) do
  local saved = redis.call('HMGET', key, 'time', 'tokens')
  local tokens = capacity
  if saved[1] then
    tokens = math.min(capacity, tonumber(saved[2]) + math.max(0, now - tonumber(saved[1])) * limit)
  end
  if tokens < 60000 then
    return 0
  end
  remaining[i] = tokens - 60000
end
for i, key in ipairs(KEYS) do
  redis.call('HSET', key, 'time', now, 'tokens', remaining[i])
  redis.call('PEXPIRE', key, 60000)
end
return 1
]]

rspamd_config:register_symbol({
  name = 'LPANEL_SMTP_POLICY',
  type = 'prefilter',
  flags = 'empty,ignore_passthrough',
  priority = 10,
  callback = function(task)
    local keys, seen = {}, {}
    local limit = rate
    local recipients = task:get_recipients('smtp') or {}
    local probe, generation
    local function reject(message)
      task:set_pre_result('soft reject', message, 'lpanel_account_rate')
    end

    if #recipients == 1 and recipients[1].addr == probe_address then
      local ip = task:get_ip()
      local marker = task:get_header('X-Lpanel-Policy-Probe')
      local addr = ip and tostring(ip) or ''
      if (addr == '127.0.0.1' or addr:match('^127%.255%.%d+%.%d+$'))
        and marker and #marker == 65 then
        local key, nonce = marker:match('^([a-f0-9]+):([a-f0-9]+)$')
        if key == probe_key and #nonce == 32 then
          probe = nonce
        end
      end
      if not probe then
        reject('Reserved SMTP policy recipient')
        return
      end
    end

    local function probe_reply(result)
      reject(table.concat({'Lpanel SMTP probe', policy_generation, generation, probe, result}, ' '))
    end

    if rate then
      generation = accounts:get_key('_lpanel_generation')
      if not generation or #generation ~= 32 or not generation:match('^[a-f0-9]+$') then
        reject('SMTP policy account map unavailable')
        return
      end
    end
    if probe then
      if not rate then
        generation = 'unrated'
        probe_reply('scanned')
        return
      end
      -- The same Redis script charges a one-message bucket under a
      -- reserved account key. This cannot consume a hosted account's budget.
      keys, limit = {'LPANEL:account:_probe:' .. generation .. ':' .. probe}, 1
    elseif rate then
      for _, recipient in ipairs(recipients) do
        local account = recipient.domain and accounts:get_key(recipient.domain:lower())
        if account and not seen[account] then
          seen[account] = true
          keys[#keys + 1] = 'LPANEL:account:' .. account
        end
      end
    end
    if #keys == 0 then
      return
    end
    local function unavailable()
      reject('Mailbox account rate limiter unavailable')
    end
    local args = {charge, tostring(#keys)}
    for _, key in ipairs(keys) do
      args[#args + 1] = key
    end
    args[#args + 1] = tostring(limit)
    local sent = redis.redis_make_request(task, params, keys[1], true, function(err, result)
      if err or (result ~= 0 and result ~= 1) then
        unavailable()
      elseif probe then
        probe_reply(result == 1 and 'charged' or 'limited')
      elseif result == 0 then
        reject('Mailbox account rate limit exceeded')
      end
    end, 'EVAL', args)
    if not sent then
      unavailable()
    end
  end,
})
