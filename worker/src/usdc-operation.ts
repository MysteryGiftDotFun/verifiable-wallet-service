export type UsdcOperation = {
  fingerprint: string;
  signature: string;
  // Optional for journal entries written before resumable submission shipped.
  signedTransaction?: string;
  blockhash?: string;
  lastValidBlockHeight?: number;
  dayKey: string;
  micros: number;
  state: "pending" | "confirmed" | "failed";
};

// The operation and its day-specific limit reservation become durable together.
export const reserveUsdcOperation = `
local existing = redis.call('GET', KEYS[1])
if existing then return { 'existing', existing } end
local used = tonumber(redis.call('GET', KEYS[2]) or '0')
if used + tonumber(ARGV[1]) > tonumber(ARGV[2]) then return { 'limit' } end
redis.call('SET', KEYS[2], used + tonumber(ARGV[1]), 'EXAT', ARGV[3])
redis.call('SET', KEYS[1], ARGV[4])
return { 'created', ARGV[4] }
`;

export const completeUsdcOperation = `
local raw = redis.call('GET', KEYS[1])
local operation = cjson.decode(raw)
if operation.state ~= 'pending' then return raw end
operation.state = ARGV[1]
if operation.state == 'failed' and redis.call('EXISTS', KEYS[2]) == 1 then
  redis.call('DECRBY', KEYS[2], operation.micros)
end
raw = cjson.encode(operation)
redis.call('SET', KEYS[1], raw)
return raw
`;
