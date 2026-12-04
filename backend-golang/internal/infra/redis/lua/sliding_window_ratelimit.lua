-- sliding_window_ratelimit.lua
-- KEYS[1] = rl:{scope}:{identifier}
-- ARGV[1] = now_ms
-- ARGV[2] = window_ms
-- ARGV[3] = limit
-- ARGV[4] = unique_member

local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

local cutoff = nowMs - windowMs
redis.call("ZREMRANGEBYSCORE", key, "-inf", cutoff)
local count = redis.call("ZCARD", key)

if count >= limit then
    local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
    local retryAfterSec = 1
    if #oldest >= 2 then
        local oldestMs = tonumber(oldest[2])
        local remainMs = (oldestMs + windowMs) - nowMs
        if remainMs > 0 then
            retryAfterSec = math.ceil(remainMs / 1000)
        end
    end
    return {0, retryAfterSec}
end

redis.call("ZADD", key, nowMs, member)
redis.call("PEXPIRE", key, windowMs)
return {1, 0}
