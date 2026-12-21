-- Exercise the Rspamd callback and its Redis script with in-memory service fakes.
local rate_source = ...
local now, values, requests = 1000, {}, 0
local failure, execute
local address = 'probe@lpanel-smtp-probe.invalid'
local generation = string.rep('a', 32)
local policy = string.rep('b', 32)
local key = string.rep('e', 32)
local accounts = {
  ['example.net'] = 'alice',
  ['alias.example.net'] = 'alice',
  ['other.example.net'] = 'bob',
  _lpanel_generation = generation,
}

local function redis_call(command, key, ...)
  local arguments = {...}
  if command == 'TIME' then
    return {math.floor(now / 1000), now % 1000 * 1000}
  elseif command == 'HMGET' then
    return values[key] or {}
  elseif command == 'HSET' then
    values[key] = {arguments[2], arguments[4]}
  elseif command == 'PEXPIRE' then
    assert(arguments[1] == 60000)
  else
    error('unexpected Redis command: ' .. command)
  end
end

local redis = {
  parse_redis_server = function() return {} end,
  redis_make_request = function(_, _, _, write, callback, command, args)
    assert(write and command == 'EVAL')
    requests = requests + 1
    if failure == 'schedule' then
      return false
    elseif failure then
      callback(failure, nil)
    else
      local keys, limit = {}, assert(args[#args])
      for i = 3, #args - 1 do
        keys[#keys + 1] = args[i]
      end
      assert(tonumber(args[2]) == #keys)
      local run = assert(load(args[1], 'redis', 't', {
        KEYS = keys, ARGV = {limit}, redis = {call = redis_call},
        ipairs = ipairs, math = math, tonumber = tonumber,
      }))
      callback(nil, run())
    end
    return true
  end,
}
local setup = "local rate = 2\nlocal policy_generation = '" .. policy ..
  "'\nlocal probe_address = '" .. address .. "'\nlocal probe_key = '" .. key .. "'\n"
assert(load(setup .. rate_source, 'rate', 't', setmetatable({
  require = function(module) assert(module == 'lua_redis'); return redis end,
  rspamd_config = {
    add_kv_map = function(_, url)
      assert(url == 'file:///etc/rspamd/lpanel-accounts.map')
      return {get_key = function(_, key) return accounts[key] end}
    end,
    register_symbol = function(_, symbol) execute = symbol.callback end,
  },
}, {__index = _G})))()

local function scan(ip, marker, ...)
  local result, recipients = nil, {}
  for _, address in ipairs({...}) do
    local user, host = address:match('^(.+)@(.+)$')
    recipients[#recipients + 1] = {user = user, domain = host, addr = address}
  end
  execute({
    get_ip = function() return ip end,
    get_header = function(_, name) assert(name == 'X-Lpanel-Policy-Probe'); return marker end,
    get_recipients = function(_, kind) assert(kind == 'smtp'); return recipients end,
    set_pre_result = function(_, action, message)
      assert(action == 'soft reject')
      result = message
    end,
  })
  return result
end

local exhausted = 'Mailbox account rate limit exceeded'
local unavailable = 'Mailbox account rate limiter unavailable'
local remote = '192.0.2.1'
local nonce = string.rep('c', 32)
local marker = key .. ':' .. nonce
local reserved = 'Reserved SMTP policy recipient'
assert(not scan(remote, nil, 'unmapped@somewhere.net') and requests == 0)
assert(not scan(remote, nil, 'first@example.net', 'second@alias.example.net'))
assert(values['LPANEL:account:alice'][2] == 60000)
assert(not scan(remote, nil, 'second@alias.example.net'))
assert(scan(remote, nil, 'third@example.net', 'other@other.example.net') == exhausted)
assert(not values['LPANEL:account:bob'])

local function reply(result)
  return ('Lpanel SMTP probe %s %s %s %s'):format(policy, generation, nonce, result)
end
assert(scan('127.0.0.1', marker, address) == reply('charged'))
assert(scan('127.0.0.1', marker, address) == reply('limited'))
assert(values['LPANEL:account:_probe:' .. generation .. ':' .. nonce][2] == 0)
assert(scan('127.0.0.1', marker, address, 'third@example.net') == exhausted)
local requests_before = requests
assert(scan(remote, marker, address) == reserved)
assert(scan('127.1.3.232', marker, address) == reserved)
assert(scan('127.0.0.1', string.rep('f', 32) .. ':' .. nonce, address) == reserved)
assert(scan('127.0.0.1', 'invalid-marker', address) == reserved)
assert(requests == requests_before)
assert(scan('127.255.20.30', marker, address) == reply('limited'))
generation = string.rep('d', 32)
accounts._lpanel_generation = generation
assert(scan('127.0.0.1', marker, address) == reply('charged'))
assert(scan('127.0.0.1', marker, address) == reply('limited'))

now = now + 30000
assert(not scan(remote, nil, 'third@example.net', 'other@other.example.net'))
assert(values['LPANEL:account:alice'][2] == 0)
assert(values['LPANEL:account:bob'][2] == 60000)
failure = 'redis error'
assert(scan(remote, nil, 'other@other.example.net') == unavailable)
failure = 'schedule'
assert(scan(remote, nil, 'other@other.example.net') == unavailable)
