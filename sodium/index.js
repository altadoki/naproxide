import { Agent } from "undici";

const pools = {
  proxy: new Map(),
  sodium: new Map(),
};

const MAX_POOLS = 128;

function createPinnedAgent(addresses, connections) {
  const pinned = addresses.map(({ address, family }) => ({ address, family }));

  return new Agent({
    connections,
    pipelining: 1,
    keepAliveTimeout: 10000,
    keepAliveMaxTimeout: 60000,
    connect: {
      lookup(_hostname, options, callback) {
        let candidates = pinned;
        if (options && options.family) {
          candidates = pinned.filter((item) => item.family === options.family);
        }
        if (!candidates.length) {
          callback(new Error("No validated address is available"));
          return;
        }
        if (options && options.all) {
          callback(null, candidates);
          return;
        }
        callback(null, candidates[0].address, candidates[0].family);
      },
    },
  });
}

function getPool(profile, hostname, addresses) {
  const poolsForProfile = pools[profile];
  const signature = addresses.map((item) => item.address).sort().join(",");
  const existing = poolsForProfile.get(hostname);

  if (existing && existing.signature === signature) {
    poolsForProfile.delete(hostname);
    poolsForProfile.set(hostname, existing);
    return existing.agent;
  }

  if (existing) {
    existing.agent.close().catch(() => {});
    poolsForProfile.delete(hostname);
  }

  if (poolsForProfile.size >= MAX_POOLS) {
    const oldestKey = poolsForProfile.keys().next().value;
    const oldest = poolsForProfile.get(oldestKey);
    poolsForProfile.delete(oldestKey);
    oldest.agent.close().catch(() => {});
  }

  const agent = createPinnedAgent(addresses, profile === "sodium" ? 32 : 12);
  poolsForProfile.set(hostname, { signature, agent });
  return agent;
}

export function getProxyDispatcher(hostname, addresses) {
  return getPool("proxy", hostname, addresses);
}

export function getSodiumDispatcher(hostname, addresses) {
  return getPool("sodium", hostname, addresses);
}
