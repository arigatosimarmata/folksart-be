-- rtr_rotate_with_grace.lua
-- KEYS[1] = sess:ref:v1:{old_refresh_hash}
-- KEYS[2] = sess:rtr:grace:{old_refresh_hash}
-- KEYS[3] = sess:tok:v1:{new_access_hash}
-- KEYS[4] = sess:ref:v1:{new_refresh_hash}
-- ARGV[1] = device_id
-- ARGV[2] = attestation_hash
-- ARGV[3] = grace_ttl_sec
-- ARGV[4] = access_ttl_sec
-- ARGV[5] = refresh_ttl_sec
-- ARGV[6] = new_access_json
-- ARGV[7] = new_refresh_json
-- ARGV[8] = grace_payload_json

local oldRefKey = KEYS[1]
local graceKey = KEYS[2]
local newAccessKey = KEYS[3]
local newRefKey = KEYS[4]

local deviceID = ARGV[1]
local attestationHash = ARGV[2]
local graceTTL = tonumber(ARGV[3])
local accessTTL = tonumber(ARGV[4])
local refreshTTL = tonumber(ARGV[5])
local newAccessJSON = ARGV[6]
local newRefreshJSON = ARGV[7]
local gracePayloadJSON = ARGV[8]

if redis.call("EXISTS", oldRefKey) == 0 then
    return {"ERR_NOT_FOUND", ""}
end

local consumed = redis.call("HGET", oldRefKey, "consumed")
local storedDevice = redis.call("HGET", oldRefKey, "device_id")
local familyID = redis.call("HGET", oldRefKey, "family_id")
if not familyID then
    familyID = ""
end

if storedDevice ~= deviceID then
    return {"ERR_REUSE_DETECTED", familyID}
end

if (not consumed) or (consumed == "0") then
    redis.call("HSET", oldRefKey, "consumed", "1")
    redis.call("HSET", graceKey, "device_id", deviceID, "attestation_hash", attestationHash, "payload", gracePayloadJSON)
    redis.call("EXPIRE", graceKey, graceTTL)

    redis.call("SET", newAccessKey, newAccessJSON, "EX", accessTTL)
    redis.call("HSET", newRefKey, "payload", newRefreshJSON, "consumed", "0", "device_id", deviceID, "family_id", familyID)
    redis.call("EXPIRE", newRefKey, refreshTTL)

    return {"ROTATED", familyID}
end

if redis.call("EXISTS", graceKey) == 1 then
    local gDev = redis.call("HGET", graceKey, "device_id")
    local gAtt = redis.call("HGET", graceKey, "attestation_hash")
    if gDev == deviceID and gAtt == attestationHash then
        local payload = redis.call("HGET", graceKey, "payload")
        return {"GRACE_HIT", payload}
    end
end

return {"ERR_REUSE_DETECTED", familyID}
