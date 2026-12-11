local key = KEYS[1]
local incoming = tonumber(ARGV[1])
if not incoming or incoming <= 0 then
    return redis.error_reply("ERR invalid positive epoch version")
end

local cur = tonumber(redis.call("GET", key) or "0") or 0
if incoming > cur then
    redis.call("SET", key, tostring(incoming))
    return incoming
end
return cur
