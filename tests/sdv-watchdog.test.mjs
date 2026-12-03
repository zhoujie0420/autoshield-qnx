import test from "node:test";
import assert from "node:assert/strict";
import {
  computeCrc8,
  inspectCanFrame,
  simulateApsScheduler,
  evaluateSafetyState,
} from "../src/sdv-watchdog.mjs";

test("inspectCanFrame allows authentic CAN-FD frames with valid CRC-8 and rolling counter", () => {
  const tracker = {};
  const payload = [0x14, 0x80, 0x00, 0x2f];
  const f1 = { id: 0x120, payload, crc8: computeCrc8(payload), aliveCounter: 0, tsMs: 100 };
  const f2 = { id: 0x120, payload, crc8: computeCrc8(payload), aliveCounter: 1, tsMs: 120 };

  assert.equal(inspectCanFrame(f1, tracker).verdict, "ALLOW");
  assert.equal(inspectCanFrame(f2, tracker).verdict, "ALLOW");
});

test("inspectCanFrame quarantines CRC spoof and counter replay attacks", () => {
  const tracker = {};
  const payload = [0x22, 0x10, 0x05, 0x99];
  const valid = { id: 0x214, payload, crc8: computeCrc8(payload), aliveCounter: 4, tsMs: 200 };
  assert.equal(inspectCanFrame(valid, tracker).verdict, "ALLOW");

  const spoofCrc = { id: 0x214, payload, crc8: 0x00, aliveCounter: 5, tsMs: 210 };
  const r1 = inspectCanFrame(spoofCrc, tracker);
  assert.equal(r1.verdict, "QUARANTINE");
  assert.equal(r1.code, "ERR_CRC_MISMATCH");

  const replay = { id: 0x214, payload, crc8: computeCrc8(payload), aliveCounter: 4, tsMs: 220 };
  const r2 = inspectCanFrame(replay, tracker);
  assert.equal(r2.verdict, "QUARANTINE");
  assert.equal(r2.code, "ERR_COUNTER_REPLAY");
});

test("inspectCanFrame detects CAN-FD bus flood exceeding 12 frames per 100ms", () => {
  const tracker = {};
  const payload = [0x01, 0x02, 0x03, 0x04];
  const crc = computeCrc8(payload);
  let last = null;
  for (let i = 0; i < 13; i++) {
    last = inspectCanFrame({ id: 0x310, payload, crc8: crc, aliveCounter: i & 0x0f, tsMs: 500 + i * 5 }, tracker);
  }
  assert.equal(last.verdict, "QUARANTINE");
  assert.equal(last.code, "ERR_BUS_FLOOD");
});

test("simulateApsScheduler clamps 95% IVI_MEDIA runaway storm while protecting ADAS_CRIT 40% budget", () => {
  const res = simulateApsScheduler({
    ADAS_CRIT: 40,
    CLUSTER_HMI: 20,
    CAN_GATEWAY: 20,
    IVI_MEDIA: 95,
  });

  const adas = res.partitions.find((p) => p.id === "ADAS_CRIT");
  const ivi = res.partitions.find((p) => p.id === "IVI_MEDIA");

  assert.equal(res.overloaded, true);
  assert.equal(res.adasProtected, true);
  assert.equal(res.adasDeadlineMisses, 0);
  assert.equal(adas.allocatedPct, 40);
  assert.equal(res.iviClamped, true);
  assert.ok(ivi.allocatedPct <= 25);

  const safety = evaluateSafetyState({ quarantined: 2, totalFrames: 20, overloaded: true }, res);
  assert.equal(safety.state, "MITIGATING");
});
