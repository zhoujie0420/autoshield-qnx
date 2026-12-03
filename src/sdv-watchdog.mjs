/**
 * AutoShield QNX — Deterministic SDV CAN-FD Intrusion Watchdog &
 * QNX Adaptive Partitioning (APS) Scheduler Simulation Engine.
 * Zero external dependencies; shared identically across CLI tests and cockpit UI.
 */

export const ALLOWED_CAN_IDS = {
  0x120: { name: "Brake-by-Wire Torque", asil: "ASIL-D", maxRatePer100ms: 12 },
  0x214: { name: "EPS Steering Angle", asil: "ASIL-D", maxRatePer100ms: 12 },
  0x310: { name: "Powertrain Speed / RPM", asil: "ASIL-C", maxRatePer100ms: 12 },
  0x450: { name: "IVI Diag Telemetry", asil: "QM", maxRatePer100ms: 12 },
};

export const APS_PARTITIONS = [
  { id: "ADAS_CRIT", label: "ADAS_CRIT", asil: "ASIL-D", budgetPct: 40 },
  { id: "CLUSTER_HMI", label: "CLUSTER_HMI", asil: "ASIL-B", budgetPct: 25 },
  { id: "CAN_GATEWAY", label: "CAN_GATEWAY", asil: "ASIL-C", budgetPct: 20 },
  { id: "IVI_MEDIA", label: "IVI_MEDIA", asil: "QM", budgetPct: 15 },
];

/**
 * SAE J1850 / polynomial 0x1D CRC-8 over payload bytes.
 */
export function computeCrc8(bytes) {
  let crc = 0xff;
  for (const b of bytes || []) {
    crc ^= b & 0xff;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x80 ? ((crc << 1) ^ 0x1d) & 0xff : (crc << 1) & 0xff;
    }
  }
  return crc ^ 0xff;
}

/**
 * Validates an incoming CAN-FD frame against allowlist, CRC-8, rolling 4-bit alive counter,
 * and per-ID flood rate within a 100ms sliding window.
 */
export function inspectCanFrame(frame, tracker = {}) {
  const id = Number(frame?.id);
  const meta = ALLOWED_CAN_IDS[id];
  if (!meta) {
    return {
      verdict: "QUARANTINE",
      code: "ERR_UNKNOWN_CAN_ID",
      severity: "HIGH",
      reason: `CAN ID 0x${id.toString(16).toUpperCase()} is outside the SDV gateway allowlist.`,
    };
  }

  const tsMs = Number(frame?.tsMs) || 0;
  const payload = Array.isArray(frame?.payload) ? frame.payload : [];
  const expectedCrc = computeCrc8(payload);
  const crc = Number(frame?.crc8);
  if (crc !== expectedCrc) {
    return {
      verdict: "QUARANTINE",
      code: "ERR_CRC_MISMATCH",
      severity: "CRITICAL",
      reason: `${meta.name}: CRC-8 0x${crc.toString(16)} != expected 0x${expectedCrc.toString(16)} (possible spoof).`,
    };
  }

  const aliveCounter = Number(frame?.aliveCounter) & 0x0f;
  const entry = tracker[id] || { lastCounter: null, windowStartMs: tsMs, countInWindow: 0 };

  if (entry.lastCounter !== null) {
    const expectedNext = (entry.lastCounter + 1) & 0x0f;
    if (aliveCounter !== expectedNext) {
      return {
        verdict: "QUARANTINE",
        code: "ERR_COUNTER_REPLAY",
        severity: "CRITICAL",
        reason: `${meta.name}: alive counter ${aliveCounter} != expected ${expectedNext} (replay/drop detected).`,
      };
    }
  }

  // Update 100ms flood window
  const sameWindow = tsMs - entry.windowStartMs <= 100;
  const nextCount = sameWindow ? entry.countInWindow + 1 : 1;
  const nextWindowStart = sameWindow ? entry.windowStartMs : tsMs;

  tracker[id] = {
    lastCounter: aliveCounter,
    windowStartMs: nextWindowStart,
    countInWindow: nextCount,
  };

  if (nextCount > meta.maxRatePer100ms) {
    return {
      verdict: "QUARANTINE",
      code: "ERR_BUS_FLOOD",
      severity: "HIGH",
      reason: `${meta.name}: ${nextCount} frames within 100ms exceeds cap (${meta.maxRatePer100ms}).`,
    };
  }

  return {
    verdict: "ALLOW",
    code: "OK",
    severity: "NOMINAL",
    reason: `${meta.name} [${meta.asil}] CRC-8 & counter ${aliveCounter} verified.`,
  };
}

/**
 * Enforces QNX Adaptive Partitioning (APS) CPU guarantees when total demand > 100%.
 * Each partition is guaranteed at least min(demand, budgetPct); spare unused CPU is
 * distributed proportionally among partitions requesting more than their guaranteed budget.
 */
export function simulateApsScheduler(demands = {}) {
  const rows = APS_PARTITIONS.map((p) => {
    const demandPct = Math.max(0, Math.min(100, Number(demands[p.id] ?? p.budgetPct)));
    const guaranteedAlloc = Math.min(demandPct, p.budgetPct);
    const excessNeed = Math.max(0, demandPct - guaranteedAlloc);
    return {
      ...p,
      demandPct,
      guaranteedAlloc,
      excessNeed,
      allocatedPct: guaranteedAlloc,
      clamped: false,
    };
  });

  const usedGuaranteed = rows.reduce((s, r) => s + r.guaranteedAlloc, 0);
  const spareCpu = Math.max(0, 100 - usedGuaranteed);
  const totalExcess = rows.reduce((s, r) => s + r.excessNeed, 0);

  if (spareCpu > 0 && totalExcess > 0) {
    for (const r of rows) {
      if (r.excessNeed > 0) {
        const bonus = Math.min(r.excessNeed, +(spareCpu * (r.excessNeed / totalExcess)).toFixed(1));
        r.allocatedPct = +(r.allocatedPct + bonus).toFixed(1);
      }
    }
  }

  for (const r of rows) {
    r.clamped = r.allocatedPct + 0.05 < r.demandPct;
  }

  const adasRow = rows.find((r) => r.id === "ADAS_CRIT");
  const totalDemandPct = +rows.reduce((s, r) => s + r.demandPct, 0).toFixed(1);
  const totalAllocatedPct = +rows.reduce((s, r) => s + r.allocatedPct, 0).toFixed(1);
  const adasDeadlineMisses = adasRow && adasRow.allocatedPct + 0.05 < Math.min(adasRow.demandPct, adasRow.budgetPct) ? 1 : 0;

  return {
    partitions: rows,
    totalDemandPct,
    totalAllocatedPct,
    overloaded: totalDemandPct > 100,
    iviClamped: Boolean(rows.find((r) => r.id === "IVI_MEDIA")?.clamped),
    adasProtected: adasDeadlineMisses === 0,
    adasDeadlineMisses,
  };
}

/**
 * Computes top-level ISO 26262 safety state for the cockpit HUD.
 */
export function evaluateSafetyState(inspectionStats = {}, apsResult = {}) {
  const quarantined = Number(inspectionStats.quarantined) || 0;
  const totalFrames = Math.max(1, Number(inspectionStats.totalFrames) || 1);
  const floodActive = Boolean(inspectionStats.floodActive);
  const overloaded = Boolean(apsResult.overloaded);

  if (!apsResult.adasProtected || quarantined / totalFrames >= 0.4) {
    return { state: "DEGRADED_SAFE_HOLD", aebLatencyMs: 2.1, alerts: quarantined + (overloaded ? 1 : 0) };
  }
  if (quarantined > 0 || floodActive || overloaded) {
    return { state: "MITIGATING", aebLatencyMs: 1.2, alerts: quarantined + (overloaded ? 1 : 0) };
  }
  return { state: "NOMINAL", aebLatencyMs: 1.1, alerts: 0 };
}
