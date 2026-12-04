-- commit_or_rollback_device_slot.lua
-- KEYS[1] = cust:dev:active:{uid}
-- KEYS[2] = cust:dev:rsv:{uid}:{rsv_id}
-- ARGV[1] = mode ("COMMIT" | "ROLLBACK")
-- ARGV[2] = device_id
-- ARGV[3] = rsv_id
-- ARGV[4] = commit_value (COMMIT) OR old_session_ref (ROLLBACK)
-- ARGV[5] = max_ttl_sec

local activeKey = KEYS[1]
local rsvKey = KEYS[2]
local mode = ARGV[1]
local deviceID = ARGV[2]
local rsvID = ARGV[3]
local valueArg = ARGV[4]
local maxTTL = tonumber(ARGV[5])

local prefix = "RESERVE:" .. rsvID .. ":"
local cur = redis.call("HGET", activeKey, deviceID)

if (not cur) or (string.sub(cur, 1, #prefix) ~= prefix) then
    redis.call("DEL", rsvKey)
    return "STALE_RESERVATION"
end

if mode == "COMMIT" then
    redis.call("HSET", activeKey, deviceID, valueArg)
    if maxTTL and maxTTL > 0 then
        redis.call("EXPIRE", activeKey, maxTTL)
    end
    redis.call("DEL", rsvKey)
    return "OK"
end

if mode == "ROLLBACK" then
    if valueArg and valueArg ~= "" then
        redis.call("HSET", activeKey, deviceID, valueArg)
    else
        redis.call("HDEL", activeKey, deviceID)
    end
    redis.call("DEL", rsvKey)
    return "OK"
end

return "INVALID_MODE"
