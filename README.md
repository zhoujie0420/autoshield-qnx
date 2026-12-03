# 🛡️ AutoShield QNX — SDV CAN-FD Intrusion Watchdog & QNX APS Cockpit

**QNX Global Hackathon 2026**
- **Track**: **Automotive & Mobility** (+ Bonus: *Best use of QNX-specific Technologies*)
- **Live Interactive Cockpit & APS Simulator**: https://zhoujie0420.github.io/autoshield-qnx/

## What It Does
Software-Defined Vehicles (SDVs) consolidate safety-critical ADAS braking, instrument clusters, CAN-FD gateways, and Android/QM infotainment onto a single high-compute SoC. **AutoShield QNX** protects the vehicle bus and deterministic RTOS CPU budgets with three unified components:

1. **QNX Neutrino Resource Manager (`c-src/autoshield_resmgr.c`)**:
   - Real C11 implementation registering `/dev/autoshield` via `<sys/iofunc.h>` / `<sys/dispatch.h>` and joining a dedicated `CAN_GATEWAY` **QNX Adaptive Partition (`<sys/sched_aps.h>`)** on QNX SDP 8.0 (`qnx/autoshield.build`), plus portable host `--self-test`.
2. **Deterministic CAN-FD Intrusion Watchdog (`src/sdv-watchdog.mjs`)**:
   - Validates incoming CAN-FD frames (`0x120` Brake-by-Wire, `0x214` EPS Steering, `0x310` Speed/RPM, `0x450` IVI Diag) against SAE J1850 **CRC-8** (`0x1D`), **4-bit rolling alive counter**, and **100ms flood-rate thresholds**, quarantining spoofed/replayed/flooded frames before they reach actuators.
3. **Interactive Digital Cockpit & QNX APS Live Simulator (`docs/`)**:
   - Inject a **CAN-FD Flood + Spoof** attack or a **95% IVI Runaway CPU Storm** live in the browser to watch QNX Adaptive Partitioning clamp `IVI_MEDIA` while guaranteeing `ADAS_CRIT` (`ASIL-D`, `40%` budget) suffers **0 deadline misses**.

## Build, Run & Verify
```bash
# 1. Run JavaScript watchdog & APS unit tests (4/4 passing)
npm test

# 2. Compile and run the C11 QNX Resource Manager host self-test
make test && make clean

# 3. Cross-compile for QNX SDP 8.0 x86_64 target
make qnx
```

## License
MIT
