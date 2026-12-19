const HttpError = require('../utils/http-error');

// Removes circular obligations while preserving the creditor/debtor path.
// Currency amounts are converted to integer paise to avoid floating-point drift.
function findCycle(edges) {
  const adjacency = new Map();
  edges.forEach((edge, index) => {
    if (edge.amount <= 0n) return;
    if (!adjacency.has(edge.from)) adjacency.set(edge.from, []);
    adjacency.get(edge.from).push(index);
  });
  const active = new Set();
  const visited = new Set();
  const nodeStack = [];
  const edgeStack = [];
  function visit(node) {
    visited.add(node); active.add(node); nodeStack.push(node);
    for (const edgeIndex of adjacency.get(node) || []) {
      const next = edges[edgeIndex].to;
      if (active.has(next)) {
        const start = nodeStack.lastIndexOf(next);
        return [...edgeStack.slice(start), edgeIndex];
      }
      if (!visited.has(next)) {
        edgeStack.push(edgeIndex);
        const found = visit(next);
        if (found) return found;
        edgeStack.pop();
      }
    }
    nodeStack.pop(); active.delete(node); return null;
  }
  for (const node of adjacency.keys()) {
    if (!visited.has(node)) {
      const found = visit(node);
      if (found) return found;
    }
  }
  return null;
}

function calculateNetting(obligations) {
  const edgeMap = new Map();
  const balances = new Map();
  let grossPaise = 0n;
  for (const item of obligations) {
    if (!item.verified || item.is_settled) continue;
    const amount = BigInt(Math.round(Number(item.amount) * 100));
    if (amount <= 0n) continue;
    grossPaise += amount;
    balances.set(item.debtor_user_id, (balances.get(item.debtor_user_id) || 0n) - amount);
    balances.set(item.creditor_user_id, (balances.get(item.creditor_user_id) || 0n) + amount);
    const key = `${item.debtor_user_id}\u0000${item.creditor_user_id}`;
    const existing = edgeMap.get(key);
    if (existing) existing.amount += amount;
    else edgeMap.set(key, { from:item.debtor_user_id, to:item.creditor_user_id, amount });
  }
  const edges = [...edgeMap.values()];
  // Each cycle can be offset by its smallest edge; repeat until no cycle remains.
  let cycle = findCycle(edges);
  while (cycle) {
    const reduction = cycle.reduce((min,index) => edges[index].amount < min ? edges[index].amount : min, edges[cycle[0]].amount);
    for (const index of cycle) edges[index].amount -= reduction;
    cycle = findCycle(edges);
  }
  const transfers = edges.filter(edge => edge.amount > 0n).map(edge => ({
    from:edge.from, to:edge.to, amount:(Number(edge.amount)/100).toFixed(2)
  }));
  return {
    grossAmount:(Number(grossPaise)/100).toFixed(2),
    transfers,
    netTransferCount:transfers.length,
    participantNetPositions:[...balances].map(([participantId,net])=>({participantId,netAmount:(Number(net)/100).toFixed(2)}))
  };
}
module.exports = { calculateNetting };
