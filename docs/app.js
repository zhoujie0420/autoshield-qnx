import {
  computeCrc8,
  inspectCanFrame,
  simulateApsScheduler,
  evaluateSafetyState,
} from "./sdv-watchdog.mjs";

const canvas = document.getElementById("aps-canvas");
const ctx = canvas.getContext("2d");

let mode = "nominal"; // "nominal" | "attack" | "aps_storm"

function buildScenario(selectedMode) {
  const tracker = {};
  const frames = [];
  let demands = { ADAS_CRIT: 40, CLUSTER_HMI: 25, CAN_GATEWAY: 20, IVI_MEDIA: 15 };

  // Seed authentic vehicle bus telemetry
  const pBrake = [0x14, 0x80, 0x00, 0x2f];
  const pSteer = [0x22, 0x10, 0x05, 0x99];
  const pSpeed = [0x01, 0x02, 0x03, 0x04];

  for (let i = 0; i < 6; i++) {
    const fBrake = { id: 0x120, payload: pBrake, crc8: computeCrc8(pBrake), aliveCounter: i, tsMs: 100 + i * 20 };
    frames.push({ frame: fBrake, res: inspectCanFrame(fBrake, tracker) });
    const fSteer = { id: 0x214, payload: pSteer, crc8: computeCrc8(pSteer), aliveCounter: i, tsMs: 105 + i * 20 };
    frames.push({ frame: fSteer, res: inspectCanFrame(fSteer, tracker) });
  }

  if (selectedMode === "attack") {
    demands = { ADAS_CRIT: 40, CLUSTER_HMI: 22, CAN_GATEWAY: 32, IVI_MEDIA: 16 };
    const spoofSteer = { id: 0x214, payload: [0xff, 0xff, 0x00, 0x11], crc8: 0x13, aliveCounter: 6, tsMs: 230 };
    frames.push({ frame: spoofSteer, res: inspectCanFrame(spoofSteer, tracker) });

    const replayBrake = { id: 0x120, payload: pBrake, crc8: computeCrc8(pBrake), aliveCounter: 2, tsMs: 235 };
    frames.push({ frame: replayBrake, res: inspectCanFrame(replayBrake, tracker) });

    for (let j = 0; j < 13; j++) {
      const fFlood = { id: 0x310, payload: pSpeed, crc8: computeCrc8(pSpeed), aliveCounter: j & 0x0f, tsMs: 500 + j * 5 };
      const res = inspectCanFrame(fFlood, tracker);
      if (j === 0 || res.verdict === "QUARANTINE") {
        frames.push({ frame: fFlood, res });
      }
    }
  } else if (selectedMode === "aps_storm") {
    demands = { ADAS_CRIT: 40, CLUSTER_HMI: 20, CAN_GATEWAY: 20, IVI_MEDIA: 95 };
    const fIvi = { id: 0x450, payload: [0x99, 0x11, 0x00, 0x02], crc8: computeCrc8([0x99, 0x11, 0x00, 0x02]), aliveCounter: 0, tsMs: 310 };
    frames.push({ frame: fIvi, res: inspectCanFrame(fIvi, tracker) });
  }

  const aps = simulateApsScheduler(demands);
  const quarantined = frames.filter((x) => x.res.verdict === "QUARANTINE").length;
  const safety = evaluateSafetyState(
    { quarantined, totalFrames: frames.length, floodActive: selectedMode === "attack" },
    aps
  );

  return { aps, frames: frames.slice().reverse(), quarantined, safety };
}

function drawApsChart(aps) {
  const W = canvas.width;
  const H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  ctx.fillStyle = "#040810";
  ctx.fillRect(0, 0, W, H);

  const padL = 135;
  const padR = 45;
  const plotW = W - padL - padR;

  // Vertical 0..100% scale gridlines
  ctx.strokeStyle = "rgba(0, 180, 255, 0.12)";
  ctx.font = "11px Inter, sans-serif";
  ctx.fillStyle = "#8ea5c2";
  for (let pct = 0; pct <= 100; pct += 25) {
    const x = padL + (pct / 100) * plotW;
    ctx.beginPath();
    ctx.moveTo(x, 22);
    ctx.lineTo(x, H - 30);
    ctx.stroke();
    ctx.fillText(`${pct}%`, x - 10, H - 10);
  }

  const rowH = 52;
  aps.partitions.forEach((p, idx) => {
    const y = 34 + idx * rowH;
    // Partition name
    ctx.fillStyle = "#eef6ff";
    ctx.font = "bold 12px Inter, sans-serif";
    ctx.fillText(p.label, 14, y + 14);
    ctx.fillStyle = "#8ea5c2";
    ctx.font = "11px Inter, sans-serif";
    ctx.fillText(`${p.asil} · Cap ${p.budgetPct}%`, 14, y + 30);

    // Track background
    ctx.fillStyle = "rgba(255, 255, 255, 0.05)";
    ctx.fillRect(padL, y + 4, plotW, 24);

    // Demand ghost bar
    const demandW = (p.demandPct / 100) * plotW;
    ctx.fillStyle = p.clamped ? "rgba(239, 68, 68, 0.28)" : "rgba(0, 180, 255, 0.15)";
    ctx.fillRect(padL, y + 4, demandW, 24);

    // Allocated solid bar
    const allocW = (p.allocatedPct / 100) * plotW;
    const barColor = p.id === "ADAS_CRIT" ? "#10b981" : p.clamped ? "#f59e0b" : "#00b4ff";
    ctx.fillStyle = barColor;
    ctx.fillRect(padL, y + 4, allocW, 24);

    // Guaranteed budget marker line
    const budgetX = padL + (p.budgetPct / 100) * plotW;
    ctx.strokeStyle = "#ffffff";
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(budgetX, y);
    ctx.lineTo(budgetX, y + 32);
    ctx.stroke();

    // Label at end of demand bar
    ctx.fillStyle = p.clamped ? "#fca5a5" : "#eef6ff";
    ctx.font = "bold 11px Inter, sans-serif";
    const statusTxt = p.clamped
      ? `Alloc ${p.allocatedPct}% (Clamped from ${p.demandPct}%)`
      : `Alloc ${p.allocatedPct}% (Demand ${p.demandPct}%)`;
    ctx.fillText(statusTxt, padL + Math.min(plotW - 180, allocW + 8), y + 20);
  });
}

function render() {
  const { aps, frames, quarantined, safety } = buildScenario(mode);

  document.getElementById("btn-nominal").classList.toggle("active", mode === "nominal");
  document.getElementById("btn-attack").classList.toggle("active", mode === "attack");
  document.getElementById("btn-storm").classList.toggle("active", mode === "aps_storm");

  const pill = document.getElementById("safety-pill");
  pill.textContent = safety.state;
  pill.className = `safety-pill state-${safety.state === "NOMINAL" ? "nominal" : safety.state === "MITIGATING" ? "mitigating" : "degraded"}`;

  const adas = aps.partitions.find((p) => p.id === "ADAS_CRIT");
  document.getElementById("kpi-adas").textContent = `${adas.allocatedPct.toFixed(1)}% / ${adas.budgetPct}%`;
  document.getElementById("kpi-misses").textContent = `${aps.adasDeadlineMisses} deadline misses · Protected`;
  document.getElementById("kpi-latency").textContent = `${safety.aebLatencyMs.toFixed(1)} ms`;
  document.getElementById("kpi-quarantine").textContent = String(quarantined);
  document.getElementById("kpi-total-frames").textContent = `of ${frames.length} inspected frames`;
  document.getElementById("kpi-aps-clamp").textContent = aps.iviClamped
    ? "APS Clamping Active: IVI_MEDIA throttled!"
    : "Partition: CAN_GATEWAY (20%)";

  document.getElementById("aps-load-badge").textContent = `Total Demand: ${aps.totalDemandPct}%`;
  drawApsChart(aps);

  document.getElementById("partition-rows").innerHTML = aps.partitions
    .map(
      (p) => `
      <div class="part-tile ${p.clamped ? "clamped" : ""}">
        <div class="part-top"><span>${p.label}</span><span>${p.allocatedPct}% CPU</span></div>
        <div class="part-nums">${p.asil} · Budget ${p.budgetPct}% · Demand ${p.demandPct}% ${p.clamped ? "⚠ CLAMPED" : "✓ OK"}</div>
      </div>`
    )
    .join("");

  document.getElementById("bus-log").innerHTML = frames
    .slice(0, 8)
    .map(
      ({ frame, res }) => `
      <div class="frame-row ${res.verdict === "QUARANTINE" ? "quarantine" : ""}">
        <span class="fid">0x${frame.id.toString(16).toUpperCase()}</span>
        <div>
          <div>${res.code} · ctr=${frame.aliveCounter} crc=0x${frame.crc8.toString(16).padStart(2, "0")}</div>
          <div class="freason">${res.reason}</div>
        </div>
        <span class="fbadge ${res.verdict}">${res.verdict}</span>
      </div>`
    )
    .join("");
}

window.__autoshieldDemo = (nextMode) => {
  mode = nextMode;
  render();
};

document.getElementById("btn-nominal").addEventListener("click", () => { mode = "nominal"; render(); });
document.getElementById("btn-attack").addEventListener("click", () => { mode = "attack"; render(); });
document.getElementById("btn-storm").addEventListener("click", () => { mode = "aps_storm"; render(); });

render();
