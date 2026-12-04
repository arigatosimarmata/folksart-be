-- reserve_device_slot.lua
-- KEYS[1] = cust:dev:active:{uid}
-- KEYS[2] = cust:dev:rsv:{uid}:{rsv_id}
-- ARGV[1] = device_id
-- ARGV[2] = rsv_id
-- ARGV[3] = now_ts (unix seconds)
-- ARGV[4] = rsv_ttl_sec (default 30)
-- ARGV[5] = max_devices (default 4)

local activeKey = KEYS[1]
local rsvKey = KEYS[2]
local deviceID = ARGV[1]
local rsvID = ARGV[2]
local nowTS = tonumber(ARGV[3])
local rsvTTL = tonumber(ARGV[4])
local maxDevices = tonumber(ARGV[5])

local raw = redis.call("HGETALL", activeKey)
local active = {}
local activeOrder = {}

for i = 1, #raw, 2 do
    local dev = raw[i]
    local val = raw[i + 1]
    local isStale = false
    if string.sub(val, 1, 8) == "RESERVE:" then
        local firstColon = string.find(val, ":", 9, true)
        if firstColon then
            local ts = tonumber(string.sub(val, firstColon + 1))
            if (not ts) or ((nowTS - ts) > rsvTTL) then
                redis.call("HDEL", activeKey, dev)
                isStale = true
            end
        end
    end
    if not isStale then
        active[dev] = val
        table.insert(activeOrder, dev)
    end
end

local rsvVal = "RESERVE:" .. rsvID .. ":" .. tostring(nowTS)

if active[deviceID] ~= nil then
    local oldRef = active[deviceID]
    redis.call("HSET", activeKey, deviceID, rsvVal)
    redis.call("SET", rsvKey, deviceID, "EX", rsvTTL)
    return {"OK_REPLACE", oldRef}
end

if #activeOrder < maxDevices then
    redis.call("HSET", activeKey, deviceID, rsvVal)
    redis.call("SET", rsvKey, deviceID, "EX", rsvTTL)
    return {"OK_NEW", ""}
end

local resp = {"ERR_FULL"}
for _, dev in ipairs(activeOrder) do
    table.insert(resp, dev)
    table.insert(resp, active[dev])
end
return resp
